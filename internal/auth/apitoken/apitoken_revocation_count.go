package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"golang.org/x/sync/errgroup"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// RevocationCap is how many self-service per-key revocation entries one
// subject may hold. A self-service revoke of a new key past it is refused
// with ErrRevocationLimit; a repeat of a key already recorded never is. A
// revoke-any (RevokeAny) is recorded in the subject's set but never counts
// toward it, so another principal's revocations cannot lock the subject out
// of minting or revoking. The subject-wide key (RevokeSubject) is not
// counted. See kdex-tech/host-manager#261.
const RevocationCap = 256

// revocationSetMax bounds a subject's counter set, self and revoke-any
// pairs together. A revoke-any is never refused, so without it the set
// would grow without bound. Past it a revoke-any is still recorded, only
// not counted, and so not compacted by a revoke-all; a self-service revoke
// within the cap takes the place of the oldest revoke-any pair instead,
// which then is in the same uncounted state.
const revocationSetMax = 4 * RevocationCap

// ErrRevocationLimit refuses a self-service revoke of a new key, and a mint,
// for a subject holding RevocationCap self-service revocations. The count
// goes down only when entries expire (RevocationTTL) or a revoke-all
// compacts them, not on a retry.
var ErrRevocationLimit = errors.New("the subject holds as many per-key revocations as this host allows")

// ErrRevocationContended is a per-key revoke's answer when the subject's
// counter kept changing under it for every one of revocationSetAttempts
// tries (concurrent revokes of the same subject). Nothing was written; the
// revoke is retryable.
var ErrRevocationContended = errors.New("revocation count: the set kept changing under contention; retry")

// revocationCountPrefix namespaces the counter keys. A jti is bare hex and a
// subject revocation starts "sub:", so neither collides with one.
const revocationCountPrefix = "revcount:"

// revocationCountKey is the key of sub's counter: a set of the per-key
// revocations made for sub (revocationSet), in the revocation class beside
// the entries it counts, so it survives host generations and the in-memory
// backend never evicts it.
func revocationCountKey(sub string) string {
	hash := sha256.Sum256([]byte(sub))
	return revocationCountPrefix + hex.EncodeToString(hash[:])
}

// RevokeOption changes how a per-key revocation is counted.
type RevokeOption func(*revokeOptions)

type revokeOptions struct {
	uncapped bool
}

// RevokeAny marks a revocation made for another subject (revoke-any): it is
// recorded in that subject's set, flagged revoke-any, so a revoke-all
// compacts it, but it never counts toward RevocationCap and is never
// refused at it.
func RevokeAny() RevokeOption {
	return func(o *revokeOptions) { o.uncapped = true }
}

// revocationPair is one per-key revocation in a subject's set: the jti it
// stored, the time it stored and when it expires, in Unix nanoseconds, and
// whether a self-service revoke recorded it (self) or only a revoke-any.
// Only self pairs count toward RevocationCap.
type revocationPair struct {
	id   [sha256.Size]byte
	at   int64
	exp  int64
	self bool
}

// revocationPairBytes is a pair's encoded size: the jti's 32 bytes, two
// 8-byte times and the self flag's byte.
const revocationPairBytes = sha256.Size + 8 + 8 + 1

// legacyRevocationPairBytes is a pair's size in the unversioned format the
// first counter release wrote, which had no self flag.
const legacyRevocationPairBytes = sha256.Size + 8 + 8

// revocationSetVersion prefixes every value encode writes. ':' is outside
// the base64 alphabet, so a value without it is the legacy format.
const revocationSetVersion = "v2:"

// revocationID is a jti's 32 bytes. Every jti is GenerateJTI's sha256 hex;
// anything else is hashed, which still names it uniquely.
func revocationID(jti string) [sha256.Size]byte {
	var id [sha256.Size]byte
	if b, err := hex.DecodeString(jti); err == nil && len(b) == len(id) {
		copy(id[:], b)
		return id
	}
	return sha256.Sum256([]byte(jti))
}

func newRevocationPair(jti string, at, exp time.Time, self bool) revocationPair {
	return revocationPair{id: revocationID(jti), at: at.UnixNano(), exp: exp.UnixNano(), self: self}
}

// jti is the pair's revocation-store key.
func (p revocationPair) jti() string {
	return hex.EncodeToString(p.id[:])
}

// revocationSet is the value of a counter key: revocationSetVersion, then
// fixed-size pairs, base64.
type revocationSet []revocationPair

func (s revocationSet) encode() string {
	buf := make([]byte, 0, len(s)*revocationPairBytes)
	for _, p := range s {
		buf = append(buf, p.id[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(p.at))
		buf = binary.BigEndian.AppendUint64(buf, uint64(p.exp))
		var flag byte
		if p.self {
			flag = 1
		}
		buf = append(buf, flag)
	}
	return revocationSetVersion + base64.RawStdEncoding.EncodeToString(buf)
}

// decodeRevocationSet reads a counter's value. One that cannot be read
// counts as empty: the counter bounds storage, and refusing every revoke of
// the subject over a bad value would be worse than an undercount. A value
// in the legacy format (no version, no flag) decodes as all revoke-any, so
// it bounds the set but never refuses the subject anything.
func decodeRevocationSet(value string) revocationSet {
	size := legacyRevocationPairBytes
	if rest, ok := strings.CutPrefix(value, revocationSetVersion); ok {
		value, size = rest, revocationPairBytes
	}
	buf, err := base64.RawStdEncoding.DecodeString(value)
	if err != nil || len(buf)%size != 0 {
		return nil
	}
	set := make(revocationSet, 0, len(buf)/size)
	for rec := range slices.Chunk(buf, size) {
		var p revocationPair
		copy(p.id[:], rec)
		p.at = int64(binary.BigEndian.Uint64(rec[sha256.Size:]))
		p.exp = int64(binary.BigEndian.Uint64(rec[sha256.Size+8:]))
		p.self = size == revocationPairBytes && rec[sha256.Size+16] == 1
		set = append(set, p)
	}
	return set
}

// selfCount is how many of s's pairs a self-service revoke recorded: the
// count RevocationCap bounds.
func (s revocationSet) selfCount() int {
	n := 0
	for _, p := range s {
		if p.self {
			n++
		}
	}
	return n
}

// oldestAny is the index of s's revoke-any pair with the earliest time, -1
// when s holds none.
func (s revocationSet) oldestAny() int {
	oldest := -1
	for i, p := range s {
		if !p.self && (oldest < 0 || p.at < s[oldest].at) {
			oldest = i
		}
	}
	return oldest
}

// live is s without the pairs that have expired at now.
func (s revocationSet) live(now int64) revocationSet {
	return slices.DeleteFunc(s, func(p revocationPair) bool { return p.exp <= now })
}

// latest is the latest expiry in s, zero when s is empty.
func (s revocationSet) latest() int64 {
	var latest int64
	for _, p := range s {
		latest = max(latest, p.exp)
	}
	return latest
}

// revocationSetAttempts bounds updateRevocationSet's runs when the latest
// expiry it guessed was wrong.
const revocationSetAttempts = 4

// updateRevocationSet rewrites sub's counter with what mutate returns for its
// live pairs (expired ones are pruned on every write), through the cache's
// atomic Update, with the key's ttl at the latest expiry it holds. Update
// takes the ttl before it runs mutate, so guess is the expected latest
// expiry; a miss runs again with the right one.
func (tm *TokenManager) updateRevocationSet(ctx context.Context, sub string, guess int64, mutate func(revocationSet) (revocationSet, bool)) error {
	key := revocationCountKey(sub)
	deadline := guess
	for range revocationSetAttempts {
		now := time.Now().UnixNano()
		var stale bool
		var need int64
		_, err := tm.revocationCache.Update(ctx, key, func(current string, _ bool) (string, bool) {
			stale = false
			next, write := mutate(decodeRevocationSet(current).live(now))
			if !write {
				return "", false
			}
			if latest := next.latest(); latest != deadline {
				stale, need = true, latest
				return "", false
			}
			return next.encode(), true
		}, cache.WithTTL(max(time.Duration(deadline-now), time.Millisecond)))
		if err != nil || !stale {
			return err
		}
		deadline = need
	}
	return ErrRevocationContended
}

// countRevocation records the revocation of jti at `at`, expiring at exp, in
// sub's set, flagged self unless the revocation is RevokeAny. A key already
// in the set is refreshed, never counted twice; on a repeat self wins (the
// subject spent its quota on the key) while the subject is below the cap,
// and a revoke-any repeat never clears the flag. A new self-service key past
// RevocationCap self pairs is refused with ErrRevocationLimit; revoke-any
// pairs never count toward it.
func (tm *TokenManager) countRevocation(ctx context.Context, sub, jti string, at, exp time.Time, o revokeOptions) error {
	self := !o.uncapped
	pair := newRevocationPair(jti, at, exp, self)
	var refused, uncounted, displaced bool
	err := tm.updateRevocationSet(ctx, sub, pair.exp, func(set revocationSet) (revocationSet, bool) {
		refused, uncounted, displaced = false, false, false
		if i := slices.IndexFunc(set, func(p revocationPair) bool { return p.id == pair.id }); i >= 0 {
			set[i].at = max(set[i].at, pair.at)
			set[i].exp = max(set[i].exp, pair.exp)
			if self && !set[i].self && set.selfCount() < RevocationCap {
				set[i].self = true
			}
			return set, true
		}
		switch {
		case self && set.selfCount() >= RevocationCap:
			refused = true
			return nil, false
		case self && len(set) >= revocationSetMax:
			// Below the cap, so the full set holds a revoke-any pair.
			oldest := set.oldestAny()
			set = slices.Delete(set, oldest, oldest+1)
			displaced = true
		case len(set) >= revocationSetMax:
			uncounted = true
			return nil, false
		}
		return append(set, pair), true
	})
	switch {
	case err != nil:
		return fmt.Errorf("failed to count the revocation: %w", err)
	case refused:
		return ErrRevocationLimit
	case uncounted:
		logf.FromContext(ctx).Info("a revoke-any revocation is recorded but not counted: the subject's revocation set is full",
			"max", revocationSetMax)
	case displaced:
		logf.FromContext(ctx).Info("a self-service revocation displaced the oldest revoke-any pair, which stays recorded but no longer counted: the subject's revocation set is full",
			"max", revocationSetMax)
	}
	return nil
}

// revocationCount is how many live self-service per-key revocations sub's
// set holds: the count RevocationCap bounds.
func (tm *TokenManager) revocationCount(ctx context.Context, sub string) (int, error) {
	current, found, _, err := tm.revocationCache.Get(ctx, revocationCountKey(sub))
	if err != nil {
		return 0, fmt.Errorf("failed to read the revocation count: %w", err)
	}
	if !found {
		return 0, nil
	}
	return decodeRevocationSet(current).live(time.Now().UnixNano()).selfCount(), nil
}

// refuseMintAtRevocationCap refuses, with ErrRevocationLimit, a mint for a
// subject AT RevocationCap self-service revocations. The headroom is the
// point: a client that drops a key it was just handed (eum's mint-failure
// cleanup) can always revoke it, since a mint succeeds only below the cap.
// A count that cannot be read fails the mint. ctx is the mint caller's
// (context.Background() for MintStatelessKey, which has no production
// caller).
func (tm *TokenManager) refuseMintAtRevocationCap(ctx context.Context, sub string) error {
	if tm.revocationCache == nil {
		return nil
	}
	count, err := tm.revocationCount(ctx, sub)
	if err != nil {
		return err
	}
	if count >= RevocationCap {
		return ErrRevocationLimit
	}
	return nil
}

// RefuseMint runs the store checks a mint of the key (aud, sub, act) would
// make now (refuseMint: the subject's revocation cap and the key's skew
// margin), for a caller that must refuse a mint before it spends something
// it cannot give back: the token endpoint, which would otherwise redeem a
// refresh token or an authorization code only to have the resource-PAT
// mint refuse it (#261, #250). It is advisory: the mint still checks, so a
// revocation landing between the two is still refused there. It returns
// ErrRevocationLimit at the cap, a RevocationSettlingError inside the
// margin, an error when the store cannot be read, and nil otherwise or with
// no revocation store.
func (tm *TokenManager) RefuseMint(ctx context.Context, aud, sub, act string) error {
	return tm.refuseMint(ctx, sub, GenerateJTI(aud, sub, act), tm.clock())
}

// compactionConcurrency bounds the per-key Updates one compaction has in
// flight.
const compactionConcurrency = 8

// compactRevocations deletes sub's per-key revocations that a subject-wide
// revocation stored at cutoff supersedes, and drops them from sub's set.
//
// An entry stored at or before cutoff, or with no readable time, is
// superseded: revoked() reads the subject key with the same
// issuedNoLaterThan rule, and a token issued at or before its entry's time
// was issued at or before cutoff. An entry stored after cutoff revokes
// tokens the subject key does not, and is kept.
//
// It runs on the background context compactInBackground gives it. The entry
// phase (the counter read and the entry Updates, at most
// compactionConcurrency in flight) has compactionTimeout; the set is then
// rewritten once, on a fresh counterRewriteTimeout of its own, so it still
// drops the pairs whose entries did expire when the entry phase ran out of
// time. A failed entry Update, or a panicking one, does not stop the others:
// the pairs whose entries were confirmed superseded are still dropped, and
// the first entry error is returned, joined with the rewrite's.
//
// Each entry is expired through its own atomic Update, which writes only
// when the entry it reads is superseded, so a concurrent re-revoke (a newer
// time) is never deleted. The set then drops a pair only when its entry was
// found superseded or gone AND the pair's own time is at or before cutoff,
// so a pair a concurrent revoke added or refreshed after cutoff stays. The
// one residue: a revoke that took its time before cutoff but lands after
// the snapshot can leave a superseded entry uncounted.
func (tm *TokenManager) compactRevocations(ctx context.Context, sub string, cutoff time.Time) error {
	timeout := compactionTimeout
	if tm.compactionEntryTimeout > 0 {
		timeout = tm.compactionEntryTimeout
	}
	entryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	current, found, _, err := tm.revocationCache.Get(entryCtx, revocationCountKey(sub))
	if err != nil || !found {
		return err
	}
	snapshot := decodeRevocationSet(current).live(time.Now().UnixNano())

	var mu sync.Mutex
	gone := make(map[[sha256.Size]byte]bool, len(snapshot))
	var g errgroup.Group
	g.SetLimit(compactionConcurrency)
	for _, p := range snapshot {
		g.Go(func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("compacting a revocation entry panicked: %v", r)
					logf.FromContext(ctx).Error(err, "the revocation entry was not compacted",
						"stack", string(debug.Stack()))
				}
			}()
			superseded, expireErr := tm.expireSupersededRevocation(entryCtx, p.jti(), cutoff)
			if expireErr != nil {
				return expireErr
			}
			if superseded {
				mu.Lock()
				gone[p.id] = true
				mu.Unlock()
			}
			return nil
		})
	}
	expireErr := g.Wait()
	if len(gone) == 0 {
		return expireErr
	}

	drop := func(set revocationSet) (revocationSet, bool) {
		return slices.DeleteFunc(set, func(p revocationPair) bool {
			return gone[p.id] && p.at <= cutoff.UnixNano()
		}), true
	}
	guess, _ := drop(slices.Clone(snapshot))
	rewriteCtx, cancelRewrite := context.WithTimeout(context.WithoutCancel(ctx), counterRewriteTimeout)
	defer cancelRewrite()
	return errors.Join(expireErr, tm.updateRevocationSet(rewriteCtx, sub, guess.latest(), drop))
}

// expireSupersededRevocation expires jti's entry at once when a subject-wide
// revocation at cutoff supersedes it, and reports whether the entry is
// superseded or already gone. The cache has no conditional delete, so the
// entry is rewritten through Update with the shortest ttl: the write lands
// only if the entry still holds what was read.
func (tm *TokenManager) expireSupersededRevocation(ctx context.Context, jti string, cutoff time.Time) (bool, error) {
	var superseded bool
	_, err := tm.revocationCache.Update(ctx, jti, func(stored string, found bool) (string, bool) {
		if !found {
			superseded = true
			return "", false
		}
		if at, perr := time.Parse(time.RFC3339Nano, stored); perr == nil && at.After(cutoff) {
			superseded = false
			return "", false
		}
		superseded = true
		return stored, true
	}, cache.WithTTL(time.Millisecond))
	return superseded, err
}
