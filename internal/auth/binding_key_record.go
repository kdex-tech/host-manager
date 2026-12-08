package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"strconv"
	"sync"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The binding-key record (#312). A user's role-binding key comes from IdP
// claims (resolveBindingKey), which only the sites holding them can compute:
// the OIDC login, an authorization-code redemption and a refresh. A PAT,
// whoami and a token exchange hold none, so they bound on the opaque sub,
// and a user whose KDexRoleBinding names their email held its roles in the
// browser and lost them on every API key. The sites that resolve the key
// therefore record it, per sub, in the host's shared auth store, and the
// claim-less sites read it back (recordedBindingKey). Which site does which
// is in allSites (bindingKeyRole).
//
//   - The value is the binding key alone, keyed on the sub, in a cache
//     namespaced per host by the cache manager. Nothing else is stored.
//   - It is written only once the login is accepted (past the enforcing
//     login gate) and its mint has succeeded: a refused or failed login
//     writes nothing (recordBindingKey's callers).
//   - Last login wins. A key equal to the sub is written as a tombstone
//     (the empty value), never deleted, so a later login that resolves to
//     the sub (an unverified email, say, or a password login, which has
//     no IdP claims) un-grants what an earlier one recorded. Reads treat
//     the tombstone as the sub. A collision fails as an under-grant.
//   - When a ClaimMappings rule writes a claim the key depends on
//     (mappedBindingClaims), such a claim may be the host's own output,
//     which #311 keeps from binding anywhere but the session that read the
//     raw id_token. The OIDC login and its refreshes still record the raw
//     key; an authorization-code redemption and its lineage, whose claims
//     were narrowed past that claim, record nothing; and only an OIDC
//     session reads the record (bindingKeyReadable, #313). Nothing at all
//     is stored when the host binds on `sub`.
//   - A record lives for max(maxSessionAge, the host's API-token maxTTL)
//     from its last write (bindingKeyRecordTTL), so a PAT minted at a login
//     binds on its key for as long as it can live. Every login and refresh
//     rewrites it; a read does not extend it.
//   - Each replica memoizes what it read for bindingKeyMemoTTL, a missing
//     record too, and a write on a replica updates its memo. A read fills
//     the memo only if no write for its sub landed on this replica while
//     it was reading, so a write always wins over a concurrent read.
//     Another replica sees a change within bindingKeyMemoTTL.
//   - A failed write or read is an under-grant, never an error: the PAT
//     binds on what the store last held, or on its sub. A failed write is
//     retried once; a write that still fails is memoized on this replica,
//     which then serves what the login resolved for bindingKeyMemoTTL,
//     while other replicas read what the store last held.

// bindingKeyLookupTimeout bounds the per-request read on the claim-less
// sites, so a slow shared store degrades them to binding on the sub rather
// than stalling them.
const bindingKeyLookupTimeout = 100 * time.Millisecond

// bindingKeyWriteTimeout bounds each write attempt at a login or refresh.
const bindingKeyWriteTimeout = time.Second

// defaultBindingKeyTTL is the record's lifetime floor for an Exchanger built
// with no maxSessionAge (a Config literal); Build always sets one, defaulting
// to the same 24h.
const defaultBindingKeyTTL = 24 * time.Hour

// bindingKeyMemoTTL is how long a replica trusts what it read, and how long
// it backs off the store after a read failed.
const bindingKeyMemoTTL = 10 * time.Second

// maxBindingKeyMemoEntries bounds the memo. Past it, expired entries are
// swept, and if none had expired the memo starts over.
const maxBindingKeyMemoEntries = 10_000

// bindingKeyClass is the record's cache class. It names the binding rule
// (the claim, and whether an email must be verified), so changing the rule
// strands every record written under the old one instead of reading, say, an
// email recorded while unverified addresses were accepted.
func bindingKeyClass(claim string, requireVerified bool) string {
	sum := sha256.Sum256([]byte(claim + "\x00" + strconv.FormatBool(requireVerified)))
	return "binding-keys." + hex.EncodeToString(sum[:6])
}

// newBindingKeyCache is the record's store, nil when the host binds on
// `sub`: there is then nothing to record.
func newBindingKeyCache(cm cache.CacheManager, cfg Config) cache.Cache {
	claim, verified := cfg.OIDC.RoleBindingClaim, cfg.OIDC.RequireEmailVerified
	if len(bindingKeyInputs(claim, verified)) == 0 {
		return nil
	}
	var maxAPITokenTTL time.Duration
	if cfg.TokenManager != nil {
		maxAPITokenTTL = cfg.TokenManager.MaxTTL()
	}
	return newUncycledCache(cm, bindingKeyClass(claim, verified), bindingKeyRecordTTL(cfg.MaxSessionAge, maxAPITokenTTL))
}

// bindingKeyRecordTTL is a record's lifetime: the longer of the host's
// maxSessionAge (defaultBindingKeyTTL when unset), which no session that
// could rewrite the record outlives, and its maximum API-token lifetime
// (TokenManager.MaxTTL, zero when unbounded), so a PAT minted at a login
// keeps the login's key for as long as it can live. An unbounded host's
// PAT can outlive the record, and binds on its sub once its user has not
// signed in for maxSessionAge.
func bindingKeyRecordTTL(maxSessionAge, maxAPITokenTTL time.Duration) time.Duration {
	if maxSessionAge <= 0 {
		maxSessionAge = defaultBindingKeyTTL
	}
	return max(maxSessionAge, maxAPITokenTTL)
}

// bindingKeyRecordable reports whether keys are recorded at all: whenever
// the host binds on a claim. On a host whose claimMappings write a claim
// the key depends on, the sites that resolve from the raw IdP claims (the
// OIDC login and its refreshes) still record, and only an OIDC session reads
// the record back (bindingKeyReadable); a site whose claims were narrowed
// past that claim records nothing (recordNarrowedBindingKey).
func (e *Exchanger) bindingKeyRecordable() bool {
	return e != nil && e.bindingKeyCache != nil
}

// bindingKeyReadable reports whether a reading site may read the record:
// always, unless a claimMappings rule writes a claim the key depends on.
// Then only an OIDC session reads it, the raw id_token's key its login
// recorded (#313 R2); every other credential binds on its sub, as #311
// rules for an authorization-code session and its PATs.
func (e *Exchanger) bindingKeyReadable(oidcSession bool) bool {
	return e.bindingKeyRecordable() && (oidcSession || len(e.mappedBindingClaims()) == 0)
}

// recordNarrowedBindingKey is recordBindingKey for a site whose claims were
// narrowed to the identity claims a claimMappings rule does not write (an
// authorization-code redemption, a refresh of its lineage;
// authCodeIdentityClaims). Where a rule writes a claim the key depends on,
// the site resolved the sub because that claim was withheld, not because it
// is the user's key, so it records nothing and the OIDC login's raw key
// stands.
func (e *Exchanger) recordNarrowedBindingKey(ctx context.Context, sub string, bs BindingSubject) {
	if len(e.mappedBindingClaims()) > 0 {
		return
	}
	e.recordBindingKey(ctx, sub, bs)
}

// recordRefreshBindingKey records the key a refresh resolved: narrowed for
// an authorization-code lineage (lineageIDPClaims), as at its redemption.
func (e *Exchanger) recordRefreshBindingKey(ctx context.Context, claims RefreshTokenClaims, bs BindingSubject) {
	if claims.AuthCodeLineage {
		e.recordNarrowedBindingKey(ctx, claims.Subject, bs)
		return
	}
	e.recordBindingKey(ctx, claims.Subject, bs)
}

// recordBindingKey records bs.Key for sub at a recording site, or a
// tombstone when the key is the sub. Its callers
// call it once the login is accepted and its mint has succeeded. Each write
// attempt is bounded by bindingKeyWriteTimeout, under ctx's values but not
// its cancellation, so a client that disconnects once its login is minted
// does not cancel the write. A failed attempt is logged at V(0), naming the
// site only, and retried once. Either way this replica memoizes the key the
// site resolved (the sub for a tombstone), so a write that still fails at
// least stops this replica serving the old key; the login or refresh still
// succeeds.
func (e *Exchanger) recordBindingKey(ctx context.Context, sub string, bs BindingSubject) {
	if e == nil || e.bindingKeyCache == nil || sub == "" || bindingKeySites[bs.Site] != bindingKeyRecords {
		return
	}
	value, key := bs.Key, bs.Key
	if bs.Key == sub {
		value, key = "", sub
	}
	ctx = context.WithoutCancel(ctx)
	defer e.bindingKeyMemo.put(sub, key)
	for attempt := 1; attempt <= 2; attempt++ {
		err := e.writeBindingKey(ctx, sub, value)
		if err == nil {
			return
		}
		bindingKeyLog.Error(err, "failed to record a role-binding key; until a write lands, this subject's PATs bind on what the store last held",
			"site", bs.Site, "attempt", attempt, "retrying", attempt == 1)
	}
}

// writeBindingKey is one write attempt, bounded by bindingKeyWriteTimeout.
func (e *Exchanger) writeBindingKey(ctx context.Context, sub, value string) error {
	ctx, cancel := context.WithTimeout(ctx, bindingKeyWriteTimeout)
	defer cancel()
	return e.bindingKeyCache.Set(ctx, sub, value)
}

// recordedBindingKey is the binding key recorded for sub, else sub: when
// nothing is recorded, when a tombstone is, when the record may not be read
// (bindingKeyReadable), or when the read fails. A read is served from this
// replica's memo when it can be,
// and fills it unless a write for sub landed here meanwhile (fill); a
// failed one is logged at V(0) under site, naming neither the key nor the
// sub, and backs reads off to the sub for bindingKeyMemoTTL.
func (e *Exchanger) recordedBindingKey(sub, site string, oidcSession bool) string {
	if !e.bindingKeyReadable(oidcSession) || sub == "" {
		return sub
	}
	key, hit, backedOff := e.bindingKeyMemo.get(sub)
	if hit {
		return key
	}
	if backedOff {
		return sub
	}
	epoch := e.bindingKeyMemo.writeEpoch(sub)
	ctx, cancel := context.WithTimeout(context.Background(), bindingKeyLookupTimeout)
	defer cancel()
	key, found, _, err := e.bindingKeyCache.Get(ctx, sub)
	if err != nil {
		e.bindingKeyMemo.backOff()
		bindingKeyLog.Error(err, "failed to read the recorded role-binding key; binding on sub",
			"site", site, "retry_after", bindingKeyMemoTTL.String())
		return sub
	}
	if !found || key == "" {
		key = sub
	}
	e.bindingKeyMemo.fill(sub, key, epoch)
	return key
}

// RecordedBindingSubject is the binding subject of a credential that carries
// no IdP claims (a PAT, a token exchange's FAT, or whoami's context): for a
// User at a reading site (bindingKeyReads), the key a login or refresh
// recorded for sub (recordedBindingKey); otherwise sub. A recorded key that
// now names a client is refused as the login would have been
// (refuseClientNamedIdentity). It changes the key only: the caller has
// already vetoed the credential.
func (e *Exchanger) RecordedBindingSubject(sub string, kind kdexv1alpha1.SubjectKind, site string) (BindingSubject, error) {
	return e.recordedBindingSubject(sub, kind, site, false)
}

// recordedBindingSubject is RecordedBindingSubject for a credential that
// may be an OIDC session (the live resolve of a host JWT), which reads the
// record even where a claimMappings rule writes a claim the key depends on
// (bindingKeyReadable).
func (e *Exchanger) recordedBindingSubject(sub string, kind kdexv1alpha1.SubjectKind, site string, oidcSession bool) (BindingSubject, error) {
	bs := BindingSubject{Key: sub, Kind: kind, Site: site}
	if kind != kdexv1alpha1.SubjectKindUser || bindingKeySites[site] != bindingKeyReads {
		return bs, nil
	}
	bs.Key = e.recordedBindingKey(sub, site, oidcSession)
	if bs.Key == sub {
		return bs, nil
	}
	return bs, e.refuseClientNamedIdentity(bs.Key)
}

// bindingKeyMemo is one replica's memo of the record: per sub, the binding
// key it last read or wrote (the sub when none), until bindingKeyMemoTTL
// after; and, after a failed read, until when it backs off the store. A
// write (put) bumps its sub's write epoch, and a read fills only if
// the epoch it took before reading the store is unchanged (fill), so a read
// that raced a write never replaces the write's entry. Epochs are striped
// by a hash of the sub, so the memo stays bounded; a write to another sub
// of the same stripe merely skips a fill. All its methods are nil-safe.
type bindingKeyMemo struct {
	mu           sync.Mutex
	now          func() time.Time
	entries      map[string]bindingKeyMemoEntry
	backoffUntil time.Time
	seed         maphash.Seed
	epochs       [bindingKeyMemoStripes]uint64
}

// bindingKeyMemoStripes is how many write epochs the memo keeps.
const bindingKeyMemoStripes = 256

type bindingKeyMemoEntry struct {
	key   string
	until time.Time
}

func newBindingKeyMemo() *bindingKeyMemo {
	return &bindingKeyMemo{now: time.Now, entries: map[string]bindingKeyMemoEntry{}, seed: maphash.MakeSeed()}
}

// stripe is sub's write-epoch slot.
func (m *bindingKeyMemo) stripe(sub string) *uint64 {
	return &m.epochs[maphash.String(m.seed, sub)%bindingKeyMemoStripes]
}

// writeEpoch is sub's write epoch, taken before a read of the store.
func (m *bindingKeyMemo) writeEpoch(sub string) uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return *m.stripe(sub)
}

// fill memoizes key, read from the store, for sub, unless a write for sub
// landed since the read took epoch: the write's entry stands.
func (m *bindingKeyMemo) fill(sub, key string, epoch uint64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if *m.stripe(sub) != epoch {
		return
	}
	m.store(sub, key)
}

// get is sub's memoized key, if one is live, and whether reads are backed
// off.
func (m *bindingKeyMemo) get(sub string) (key string, hit, backedOff bool) {
	if m == nil {
		return "", false, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if e, ok := m.entries[sub]; ok && now.Before(e.until) {
		return e.key, true, false
	}
	return "", false, now.Before(m.backoffUntil)
}

// put memoizes key, written by this replica, for sub.
func (m *bindingKeyMemo) put(sub, key string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	*m.stripe(sub)++
	m.store(sub, key)
}

// store memoizes key for sub; m.mu is held.
func (m *bindingKeyMemo) store(sub, key string) {
	now := m.now()
	if _, ok := m.entries[sub]; !ok && len(m.entries) >= maxBindingKeyMemoEntries {
		for s, e := range m.entries {
			if !now.Before(e.until) {
				delete(m.entries, s)
			}
		}
		if len(m.entries) >= maxBindingKeyMemoEntries {
			clear(m.entries)
		}
	}
	m.entries[sub] = bindingKeyMemoEntry{key: key, until: now.Add(bindingKeyMemoTTL)}
}

// backOff stops reads of the store for bindingKeyMemoTTL.
func (m *bindingKeyMemo) backOff() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.backoffUntil = m.now().Add(bindingKeyMemoTTL)
}
