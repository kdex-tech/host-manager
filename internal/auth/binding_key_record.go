package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The binding-key record (#312). A user's role-binding key comes from IdP
// claims (resolveBindingKey), which only the sites holding them can compute:
// the OIDC login, an authorization-code redemption and a refresh. A PAT and
// whoami hold none, so they bound on the opaque sub, and a user whose
// KDexRoleBinding names their email held its roles in the browser and lost
// them on every API key. Each of those three sites therefore records, per
// sub, the key it resolved, in the host's shared auth store; the claim-less
// sites read it back (recordedBindingKey).
//
//   - The value is the binding key alone, keyed on the sub, in a cache
//     namespaced per host by the cache manager. Nothing else is stored.
//   - A key equal to the sub is never stored: it deletes the record, so a
//     later login that resolves to the sub (an unverified email, say)
//     un-grants what an earlier one recorded.
//   - Nothing is recorded, and nothing read, when the host binds on `sub`,
//     or when a ClaimMappings rule writes a claim the key depends on
//     (mappedBindingClaims): such a key may be the host's own output, which
//     #311 keeps from binding anywhere but the session that read the raw
//     id_token.
//   - The record lives for the host's maxSessionAge from its last write:
//     every login and refresh rewrites it, and no session that could still
//     write it outlives that.
//   - A failed write or read is an under-grant, never an error: the PAT
//     binds on its sub, as before #312.

// bindingKeyLookupTimeout bounds the per-request read on the PAT paths and
// whoami, so a slow shared store degrades them to binding on the sub rather
// than stalling them.
const bindingKeyLookupTimeout = 100 * time.Millisecond

// bindingKeyWriteTimeout bounds the write at a login or refresh.
const bindingKeyWriteTimeout = time.Second

// defaultBindingKeyTTL is the record's lifetime for an Exchanger built with
// no maxSessionAge (a Config literal); Build always sets one, defaulting to
// the same 24h.
const defaultBindingKeyTTL = 24 * time.Hour

// recordingSites is where a user's binding key is resolved from IdP claims,
// and so where it is recorded. The session-grant refresh is not one: it
// re-resolves from a session token the host's ClaimMappings shaped.
var recordingSites = map[string]bool{
	SiteOIDCLogin: true,
	SiteAuthCode:  true,
	SiteRefresh:   true,
}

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
	return newUncycledCache(cm, bindingKeyClass(claim, verified), bindingKeyTTL(cfg.MaxSessionAge))
}

func bindingKeyTTL(maxSessionAge time.Duration) time.Duration {
	if maxSessionAge > 0 {
		return maxSessionAge
	}
	return defaultBindingKeyTTL
}

// bindingKeyRecordable reports whether keys are recorded and read at all.
func (e *Exchanger) bindingKeyRecordable() bool {
	return e != nil && e.bindingKeyCache != nil && len(e.mappedBindingClaims()) == 0
}

// recordBindingKey records bs.Key for sub when bs was resolved at a
// recording site, and deletes the record when the key is the sub. A failure
// is logged and otherwise ignored: the login or refresh still succeeds, and
// the PAT binds on its sub.
func (e *Exchanger) recordBindingKey(sub string, bs BindingSubject) {
	if !recordingSites[bs.Site] || e == nil || e.bindingKeyCache == nil || sub == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), bindingKeyWriteTimeout)
	defer cancel()
	var err error
	if bs.Key == sub || !e.bindingKeyRecordable() {
		err = e.bindingKeyCache.Delete(ctx, sub)
	} else {
		err = e.bindingKeyCache.Set(ctx, sub, bs.Key)
	}
	if err != nil {
		bindingKeyLog.V(1).Info("failed to record a role-binding key; PATs for this subject bind on sub",
			"site", bs.Site, "error", err.Error())
	}
}

// recordedBindingKey is the binding key recorded for sub, else sub: when
// nothing is recorded, when recording is off, or when the read fails, which
// is logged at V(1) under site. Never logs the key or the sub.
func (e *Exchanger) recordedBindingKey(sub, site string) string {
	if !e.bindingKeyRecordable() || sub == "" {
		return sub
	}
	ctx, cancel := context.WithTimeout(context.Background(), bindingKeyLookupTimeout)
	defer cancel()
	key, found, _, err := e.bindingKeyCache.Get(ctx, sub)
	if err != nil {
		bindingKeyLog.V(1).Info("failed to read the recorded role-binding key; binding on sub",
			"site", site, "error", err.Error())
		return sub
	}
	if !found || key == "" {
		return sub
	}
	return key
}

// RecordedBindingSubject is the binding subject of a credential that carries
// no IdP claims (a PAT, or whoami's context): for a User, the key a login or
// refresh recorded for sub (recordedBindingKey); for any other kind, sub. A
// recorded key that now names a client is refused as the login would have
// been (refuseClientNamedIdentity). It changes the key only: the caller has
// already vetoed the credential.
func (e *Exchanger) RecordedBindingSubject(sub string, kind kdexv1alpha1.SubjectKind, site string) (BindingSubject, error) {
	bs := BindingSubject{Key: sub, Kind: kind, Site: site}
	if kind != kdexv1alpha1.SubjectKindUser {
		return bs, nil
	}
	bs.Key = e.recordedBindingKey(sub, site)
	if bs.Key == sub {
		return bs, nil
	}
	return bs, e.refuseClientNamedIdentity(bs.Key)
}
