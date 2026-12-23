package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/cel-go/cel"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth/dcr"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

type AuthMethod string

const (
	AuthMethodLocal  AuthMethod = "local"
	AuthMethodOIDC   AuthMethod = "oidc"
	AuthMethodOAuth2 AuthMethod = "oauth2"
)

// IDPOIDC is the `idp` claim an OIDC login and its refreshes derive: the
// session's identity claims are what the upstream IdP asserted.
const IDPOIDC = "oidc"

type CompiledMappingRule struct {
	dmapper.MappingRule
	Program cel.Program
}

type Exchanger struct {
	config Config
	// clientRegistry is the client registry as this build merged it: a
	// record of every client id this host has ever had configured, present
	// or removed, with its removal cutoff (clientRecord). Built once at
	// the end of NewExchanger, never written afterwards, so NamesClient and
	// the veto read it without a lock. See kdex-tech/host-manager#255.
	clientRegistry map[string]clientRecord
	oauth2Config   *oauth2.Config
	// oidcAuthCodeOptions are the extra authorization-URL parameters this
	// host sends the IdP -- non-empty only when offline access was requested.
	// See kdex-tech/host-manager#190.
	oidcAuthCodeOptions []oauth2.AuthCodeOption
	// oidcPrompt is the configured `prompt` every login sends upstream; a
	// login's requested prompt values are joined to it (AuthCodeURL).
	oidcPrompt        []string
	oidcProvider      *oidc.Provider
	oidcVerifier      *oidc.IDTokenVerifier
	refreshTokenCache cache.Cache
	refreshTokenTTL   time.Duration
	// refreshGraceCache and refreshGraceWindow implement the #169 rotation
	// grace window: refreshGraceCache is nil (and replayFromGrace/
	// publishToGrace are no-ops) unless Config.RefreshGraceWindow > 0.
	refreshGraceCache  cache.Cache
	refreshGraceWindow time.Duration
	// authCodeCache tracks the JTI of every unredeemed authorization code.
	// On RedeemAuthorizationCode the JTI is Get-then-Delete'd; an absent
	// JTI signals replay (or expiry) and the redemption is rejected. See
	// kdex-tech/host-manager#65 (RFC 6749 §10.5 single-use requirement).
	authCodeCache cache.Cache
	// bindingKeyCache is the binding-key record: per sub, the role-binding
	// key a login or refresh resolved from IdP claims, for the PAT paths and
	// whoami, which hold none. nil when the host binds on `sub`. Shared
	// (Valkey) so a key recorded on one replica binds on every other. See
	// binding_key_record.go and kdex-tech/host-manager#312.
	bindingKeyCache cache.Cache
	// bindingKeyMemo is this replica's memo of bindingKeyCache reads (#312).
	bindingKeyMemo *bindingKeyMemo
	// subjectResolveCache briefly memoizes the password-less backend claim
	// resolve backend claim the token bridge does per request, so a burst of
	// PAT/OAuth calls from one subject doesn't hit the backend every time. Short
	// TTL keeps grants fresh (the point of #138). Keyed by subject.
	subjectResolveCache cache.Cache
	// grantCache memoizes projected live grants (#203, #313), keyed by
	// grantCacheKey (the generation, the credential and a hash of the claims
	// its projection reads). grantGenCache holds the current generation
	// token; a membership mutation bumps it so stale-generation entries are
	// naturally missed. Both are shared (Valkey) so invalidation is fleet-wide.
	grantCache    cache.Cache
	grantGenCache cache.Cache
	// grantGenNonce + grantGenSeq produce a generation token that is unique per
	// process regardless of the wall clock, so a backward clock step can never
	// reproduce a still-cached generation value. See BumpGrantGeneration (#203).
	grantGenNonce string
	grantGenSeq   atomic.Uint64
	// grantGenSeen records that this replica has read or written a bumped
	// generation; once set, a missing generation key is a lost one and the
	// grant cache is skipped, never reset by that miss (#313 R-6b).
	grantGenSeen atomic.Bool
	// grantGenLossLog rate-limits the lost-generation log line.
	grantGenLossLog logWindow
	// grantGroup coalesces concurrent miss-path resolves for the same
	// grantCache key so a burst of parallel requests from one
	// subject (e.g. a page's fan-out right after a generation bump) fires a
	// single live ResolveClaims/Project instead of one per request (#203).
	// Zero-value singleflight.Group is ready to use. It coalesces within this
	// process only — a fan-out landing on multiple replicas still resolves once
	// per replica, acceptable because each resolve is cheap and idempotent.
	grantGroup singleflight.Group
	// grantFailures remembers this replica's failed live resolves briefly,
	// so an outage costs one Lookup and one log line per window (#313).
	grantFailures   grantFailures
	maxSessionAge   time.Duration
	sp              InternalIdentityProvider
	eventDispatcher *EventDispatcher
}

// subjectResolveCacheTTL bounds how stale a bridged caller's re-resolved backend
// claims can be. Short by design — the whole point of the fresh resolve is that
// a membership change reflects quickly (unlike a login-time snapshot).
const subjectResolveCacheTTL = 60 * time.Second

const (
	// sessionGrantTTL is intentionally kept equal to subjectResolveCacheTTL by
	// design (they bound the same freshness horizon), but is not required to be —
	// each may move independently if a future freshness requirement diverges.
	sessionGrantTTL = 60 * time.Second
	grantGenTTL     = 24 * time.Hour
	grantGenKey     = "current"
	// grantResolveTimeout bounds every shared-cache (Valkey) call the live grant
	// resolve (resolveLiveGrants) makes, so a slow shared cache cannot hang the
	// whole authenticated surface. A timed-out Get falls through to a fresh
	// resolve, and a timed-out Set only skips caching. See
	// kdex-tech/host-manager#203 (PERF-F2) and #313.
	grantResolveTimeout = 50 * time.Millisecond
)

// MaxRefreshGraceWindow is the hard ceiling on Config.RefreshGraceWindow.
// The window exists to absorb the few hundred milliseconds a real client's
// parallel refreshes span (RFC 9700 4.14); anything on that order is
// covered well inside a minute. Past it the knob stops being a race
// absorber and becomes a replay window: a consumed refresh token keeps
// returning a live access/ID/refresh set for its whole duration, and the
// minted set sits at rest in the cache for just as long. A misconfigured
// `--refresh-grace-window=24h` would silently convert single-use rotation
// into 24h replay, so NewExchanger clamps to this and says so.
const MaxRefreshGraceWindow = 60 * time.Second

// refreshGraceMaxItems bounds the in-memory grace cache. See the comment at
// its GetCache call in NewExchanger for the arithmetic.
const refreshGraceMaxItems = 10000

// scopeOfflineAccess is the OIDC Core 11 scope that asks the provider for a
// refresh token. It is NOT one of SupportedScopes: that vocabulary is what
// THIS host grants its own clients, whereas this value is only ever sent
// upstream. See kdex-tech/host-manager#190.
const scopeOfflineAccess = "offline_access"

// defaultSessionScopes is what a browser session is granted when no client
// asked for a scope: the full identity set. Shared by the two flows that
// establish a browser session -- LoginLocal and the OIDC callback -- so a
// session's granted scope does not depend on which one minted it, and so a
// rotation of either reproduces the same set. See kdex-tech/host-manager#189.
var defaultSessionScopes = []string{"email", "entitlements", "openid", "profile", "roles"}

// authCodeTTL is the upper bound on how long an unredeemed authorization
// code remains valid. Slightly longer than the 10-minute default Exp on
// AuthorizationCodeClaims so the cache TTL doesn't expire the JTI ahead
// of the code itself. Codes are typically redeemed within seconds.
const authCodeTTL = 15 * time.Minute

// RefreshTokenClaims holds the data stored inside a refresh token entry in the cache.
type RefreshTokenClaims struct {
	AuthMethod       AuthMethod `json:"auth_method"`
	ClientID         string     `json:"cid"`
	ExpiresAt        int64      `json:"exp"`
	IssuedAt         int64      `json:"iat"`
	OriginalIssuedAt int64      `json:"oiat"`
	// PredecessorID is the id of the refresh token this one ROTATED FROM,
	// set only by RedeemRefreshToken. It is the key the #169 grace record
	// for that rotation lives under, and exists so RevokeRefreshToken can
	// tear the record down at logout -- the grace record is keyed by the
	// CONSUMED token, which is not the value the cookie holds afterwards,
	// so revocation has no other way to find it. Empty on a freshly minted
	// (non-rotated) token and on records written before this field
	// existed; omitempty keeps those round-tripping unchanged.
	PredecessorID string `json:"pid,omitempty"`
	Scope         string `json:"scp"`
	Subject       string `json:"sub"`
	// AuthCodeLineage marks a session issued by an authorization-code
	// redemption (mintTokensFromCode) and every rotation of it. Its IDPClaims
	// are the narrowed identity set taken from a SESSION token, which the
	// host's ClaimMappings already shaped, so each refresh re-narrows them
	// against the current mapping set (authCodeIdentityClaims). AuthMethod
	// cannot say this: the auth-code and password grants both record
	// "oauth2". False on every other lineage, the OIDC login's included
	// (it binds on the raw id_token by design), and on records written
	// before this field existed, which keep the pre-existing replay;
	// omitempty keeps those round-tripping unchanged. See
	// kdex-tech/host-manager#311.
	AuthCodeLineage bool `json:"acl,omitempty"`
	// IDPClaims is the claim set the session's mint carries forward. For the
	// OIDC login it is what the upstream IdP asserted at login, minus
	// reservedMintClaims. For an auth-code lineage it is only the narrowed
	// identity set (authCodeIdentityClaims): the signer's identity claims and
	// the role-binding claim, never a ClaimMappings target, re-narrowed at
	// every refresh. Rotation re-mints through mintTokensFromSubject,
	// which knows only what FindInternalRolesAndEntitlements returns -- so
	// without this every IdP-supplied claim (email, profile, and any custom
	// claim a host's ClaimMappings reads as an INPUT) would vanish at the
	// first rotation, an hour into the session. Empty for the other grants
	// (local, password, client) and for records written before this field
	// existed; omitempty keeps those round-tripping unchanged.
	//
	// The OIDC login's set is deliberately NOT allowlisted down to the claims
	// the signer projects: a host's ClaimMappings is CEL over the WHOLE
	// signing context, so any claim can be a mapper INPUT, and a fixed
	// allowlist is exactly what would drop the custom one some tenant depends
	// on. (The auth-code set is narrowed because its source is this host's
	// own session token, not the IdP; see authCodeIdentityClaims.) The cost
	// is that identity claims (email, name, ...) now sit in the refresh-token
	// cache beside the `sub` already there -- same store, same trust
	// boundary, more PII at rest. See kdex-tech/host-manager#189 and #311.
	IDPClaims jwt.MapClaims `json:"idpc,omitempty"`
	// UpstreamRefreshToken is the refresh token the IdP issued for this
	// session, held so a rotation can re-derive the user from the IdP instead
	// of replaying IDPClaims. Empty unless offline access was requested and
	// the provider issued one.
	//
	// This is a long-lived THIRD-PARTY credential living in the same cache as
	// this host's own refresh tokens -- the trust boundary is unchanged, but
	// the value of the store is not. See kdex-tech/host-manager#190.
	UpstreamRefreshToken string `json:"urt,omitempty"`
}

// TokenSet is the result of a token minting operation.
//
// On success every field is populated as the grant allows. On failure the
// zero value is returned EXCEPT for Subject, which is set whenever the
// failing operation had already established a server-vouched subject --
// decrypted authorization-code claims, a stored refresh-token record, a
// credential-store hit, or an authenticated client. This lets the token
// endpoint attribute a rejected exchange to an identity instead of logging
// `"subject": ""`. See kdex-tech/host-manager#158.
//
// Callers must still gate on the returned error: a non-empty Subject says
// who the request was about, never that it succeeded.
type TokenSet struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
	Scope        string
	Subject      string
	// ExpiresIn is AccessToken's lifetime when it is not the host's
	// TokenTTL (a function-audience token: FunctionTokenTTL); zero means
	// TokenTTL.
	ExpiresIn time.Duration
}

// newUncycledCache constructs an unconditional, Uncycled cache class with the
// given TTL. Factored so the several identically-shaped grant/token caches share
// one construction site (#203 DRY-5). Conditionally-created caches (e.g. the
// #169 refresh-grace cache, which also sets MaxItems) build their options inline.
func newUncycledCache(cm cache.CacheManager, class string, ttl time.Duration) cache.Cache {
	return cm.GetCache(class, cache.CacheOptions{TTL: &ttl, Uncycled: true})
}

func NewExchanger(
	ctx context.Context,
	cfg Config,
	cacheManager cache.CacheManager,
	sp InternalIdentityProvider,
	dispatcher *EventDispatcher,
) (*Exchanger, error) {
	ex := &Exchanger{
		config:          cfg,
		refreshTokenTTL: cfg.RefreshTokenTTL,
		maxSessionAge:   cfg.MaxSessionAge,
		sp:              sp,
		eventDispatcher: dispatcher,
	}
	// Seed the per-process grant-generation nonce once. Combined with an atomic
	// counter in BumpGrantGeneration it makes each generation token unique for
	// this process's lifetime, independent of the wall clock (#203).
	var nonce [8]byte
	if _, rerr := rand.Read(nonce[:]); rerr != nil {
		ex.grantGenNonce = strconv.FormatInt(time.Now().UnixNano(), 10)
	} else {
		ex.grantGenNonce = hex.EncodeToString(nonce[:])
	}
	if cacheManager != nil {
		ex.refreshTokenCache = newUncycledCache(cacheManager, "refresh-tokens", ex.refreshTokenTTL)
		// Single-use tracking for authorization codes. See #65.
		ex.authCodeCache = newUncycledCache(cacheManager, "auth-codes", authCodeTTL)
		// The binding-key record. See #312.
		ex.bindingKeyCache = newBindingKeyCache(cacheManager, cfg)
		ex.bindingKeyMemo = newBindingKeyMemo()
		// Short-lived memoization of the token-bridge backend claim resolve. See #138.
		ex.subjectResolveCache = newUncycledCache(cacheManager, "subject-resolve", subjectResolveCacheTTL)
		// Browser-session grant cache + its generation key. See #203.
		ex.grantCache = newUncycledCache(cacheManager, "session-grants", sessionGrantTTL)
		ex.grantGenCache = newUncycledCache(cacheManager, "session-grant-gen", grantGenTTL)
		// Grace window for concurrent refresh presentations (#169). Holds
		// the winner's MINTED RESULT keyed by the CONSUMED token id, so
		// losers replay it rather than minting a second lineage.
		if cfg.RefreshGraceWindow > 0 {
			gw := cfg.RefreshGraceWindow
			if gw > MaxRefreshGraceWindow {
				// Clamped, not rejected: this process is the site's
				// serving path, and refusing to start over one flag takes
				// the whole host down, which is a worse outcome than
				// running with a safe window. Clamped LOUDLY rather than
				// silently, because the running config no longer matches
				// what the operator asked for.
				logf.FromContext(ctx).Info(
					"refresh grace window exceeds the maximum and has been clamped; "+
						"the window is a replay window, and a long one turns single-use rotation "+
						"into ordinary replay while keeping a live minted token set at rest for its duration",
					"requested", cfg.RefreshGraceWindow.String(),
					"applied", MaxRefreshGraceWindow.String())
				gw = MaxRefreshGraceWindow
			}
			ex.refreshGraceWindow = gw
			// MaxItems is set explicitly: the cache defaults to 1000 with
			// LRU eviction, which at the 10s default window is only ~100
			// refreshes/s before records are evicted INSIDE their own
			// window and concurrent losers fall silently to not-found --
			// fail-closed, but a silent regression back into #169 on
			// exactly the load it targets. 10000 gives ~1000/s at the
			// default and ~166/s at the 60s ceiling. Only the in-memory
			// backend enforces this; ValkeyCache stores the value and
			// leaves eviction to the server.
			graceMaxItems := refreshGraceMaxItems
			ex.refreshGraceCache = cacheManager.GetCache("refresh-grace", cache.CacheOptions{
				MaxItems: &graceMaxItems,
				TTL:      &gw,
				Uncycled: true,
			})
		}
	}

	if cfg.IsOIDCEnabled() {
		provider, err := oidc.NewProvider(ctx, cfg.OIDC.ProviderURL)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize OIDC provider: %w", err)
		}
		ex.oidcProvider = provider
		ex.oidcVerifier = provider.Verifier(&oidc.Config{ClientID: cfg.OIDC.ClientID})

		scopes := []string{oidc.ScopeOpenID, "profile", "email"}
		for _, newScope := range cfg.OIDC.Scopes {
			if !slices.Contains(scopes, newScope) {
				scopes = append(scopes, newScope)
			}
		}

		ex.oauth2Config = &oauth2.Config{
			ClientID:     cfg.OIDC.ClientID,
			ClientSecret: cfg.OIDC.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  cfg.OIDC.RedirectURL,
			Scopes:       scopes,
		}

		// `offline_access` (OIDC Core 11) is the standard way to ask for a
		// refresh token, and is what an operator writes in the CR. Google
		// ignores it and wants access_type=offline instead, so the scope is
		// carried AND translated. See kdex-tech/host-manager#190.
		if slices.Contains(scopes, scopeOfflineAccess) {
			ex.oidcAuthCodeOptions = []oauth2.AuthCodeOption{oauth2.AccessTypeOffline}
			// Without this Google returns a refresh token only on a user's
			// FIRST consent for the client, so a re-login after the token is
			// lost silently yields a session with no upstream grant -- some
			// sessions re-validated against the IdP and some not, with nothing
			// to distinguish them. The cost is a consent screen on every
			// login, which is why the whole thing is opt-in. Kept apart from
			// oidcAuthCodeOptions so a login's own prompt is joined to it
			// rather than overwriting it (#233).
			ex.oidcPrompt = []string{"consent"}
		}
	}

	// Last, after everything that can fail: a configuration whose Exchanger
	// never builds never takes effect, so it must not reserve a client id in
	// the registry, where a reservation is forever (#255, quad 2026-10-28).
	registry, err := loadClientRegistry(ctx, cacheManager, cfg.Clients)
	if err != nil {
		return nil, err
	}
	ex.clientRegistry = registry

	return ex, nil
}

// ResolveInternalRolesAndEntitlements maps a binding subject (its key, kind
// and site) to its internal roles and entitlements through the
// KDexRole/KDexRoleBinding resolution (scopeProvider.FindInternalRolesAndEntitlements).
// It is the single entry point every site but local password login resolves
// through (that one resolves inside the provider, through the same
// resolveBindings), so it is where an empty kind is logged at V(0) and where
// the site's role-binding line is written. Returns empty slices
// (fail-closed) when no identity provider is wired. See
// kdex-tech/host-manager#103 and #255.
func (e *Exchanger) ResolveInternalRolesAndEntitlements(bs BindingSubject) ([]string, []string, error) {
	if e == nil || e.sp == nil {
		return nil, nil, nil
	}
	return resolveBindings(e.sp, bs)
}

// EmitLogout dispatches the logout event to any configured event hooks.
// When refreshTokenID names a still-cached refresh token, its
// RefreshTokenClaims are read (without consuming the record -- the caller
// typically still needs it for its own RevokeRefreshToken call) and used to
// populate Subject/ClientID/Scope/AuthMethod/SessionID on the payload.
// Logout STILL fires, with an empty Subject, when refreshTokenID is empty,
// unknown, or its record fails to parse -- a hook must see every logout, not
// only the ones with a resolvable identity.
//
// idToken is currently unused; the parameter is reserved for future OIDC
// end-session correlation.
//
// Nil-safe (both e and e.eventDispatcher). This is a barrier: it may block
// the caller up to the slowest enforcing-logout hook's timeout.
func (e *Exchanger) EmitLogout(ctx context.Context, refreshTokenID, _ string) {
	if e == nil {
		return
	}
	p := EventPayload{Event: EventLogout}
	if refreshTokenID != "" {
		if claims, ok := e.lookupRefreshClaims(ctx, refreshTokenID); ok {
			p.Subject = claims.Subject
			p.ClientID = claims.ClientID
			p.Scope = claims.Scope
			p.AuthMethod = string(claims.AuthMethod)
			p.SessionID = refreshTokenID
		}
	}
	e.eventDispatcher.Logout(ctx, p)
}

// lookupRefreshClaims reads (without consuming) the RefreshTokenClaims cached
// under tokenID. Returns ok=false when refresh tokens aren't enabled, the
// record is absent, the cache read errors, or the record doesn't parse --
// callers treat every one of those as "nothing to recover", never as an
// error to surface. Uses Get rather than RevokeRefreshToken's GetAndDelete:
// EmitLogout must not consume the record out from under a RevokeRefreshToken
// call the caller may still make.
func (e *Exchanger) lookupRefreshClaims(ctx context.Context, tokenID string) (RefreshTokenClaims, bool) {
	if !e.IsRefreshTokenEnabled() {
		return RefreshTokenClaims{}, false
	}
	raw, found, _, err := e.refreshTokenCache.Get(ctx, tokenID)
	if err != nil || !found {
		return RefreshTokenClaims{}, false
	}
	return decodeRefreshTokenClaims(raw)
}

// decodeRefreshTokenClaims unmarshals a raw refresh-token cache record into
// RefreshTokenClaims. Shared by every reader of that record (RevokeRefreshToken,
// which reaches it via GetAndDelete, and lookupRefreshClaims, via Get) so the
// record's shape is decoded in exactly one place.
func decodeRefreshTokenClaims(raw string) (RefreshTokenClaims, bool) {
	var claims RefreshTokenClaims
	if json.Unmarshal([]byte(raw), &claims) != nil {
		return RefreshTokenClaims{}, false
	}
	return claims, true
}

// ExchangeSubjectToken performs an RFC 8693 token exchange: it verifies a
// host-issued subject_token (a FAT), re-resolves the subject's entitlements,
// and mints a fresh JWT addressed to targetAudience. The subject_token's
// audience is intentionally NOT checked -- a FAT's aud is a function, not the
// host -- but its signature, issuer and expiry are. The minted token carries
// the subject's re-resolved entitlements (never the subject_token's), so the
// target function's own entitlement checks remain authoritative. An `act` claim
// records the calling function (the subject_token's audience) for audit, with
// the subject_token's own `act` nested beneath it (RFC 8693 §4.1), so a chain
// of exchanges keeps every function in it. A subject_token whose chain is
// already maxActorChainDepth deep, or whose `act` is malformed, is refused as
// an invalid subject_token (#334). The minted token carries the
// subject_token's `scope` and `scp` unchanged, absent when it has none, so a
// target that gates on scope sees the caller's narrowing (#334).
//
// The re-resolved entitlements must pass the target's function grant
// (target.Permits), the check the proxy runs before it mints a FAT for that
// function; otherwise the exchange is refused with ErrTargetNotPermitted,
// which the token endpoint answers as an unknown target (#332).
//
// The minted token lives FunctionTokenTTL and never past the subject_token's
// own exp, so exchanging an exchanged token again cannot extend the
// credential beyond the FAT it started from (#332).
//
// It is VerifySubjectToken then ExchangeForSubject, without a request
// context; the token endpoint runs the two steps itself so it can verify the
// subject_token before it looks the target up (#332).
func (e *Exchanger) ExchangeSubjectToken(subjectToken string, target ExchangeTarget) (TokenSet, error) {
	subject, err := e.VerifySubjectToken(context.Background(), subjectToken)
	if err != nil {
		return TokenSet{}, err
	}
	return e.ExchangeForSubject(subject, target)
}

// maxActorChainDepth bounds the act chain a token exchange mints (RFC 8693
// §4.1): the calling function plus the actors nested beneath it. Each hop
// adds one level and the whole chain rides in every token, so an unbounded
// chain would grow the token without limit. A subject_token whose chain is
// already this deep (so the exchanged token's would be deeper) is refused as
// an invalid subject_token. Four covers every real delegation path, which is
// one hop today. See kdex-tech/host-manager#334.
const maxActorChainDepth = 4

// ExchangeSubject is a subject_token VerifySubjectToken checked: what
// ExchangeForSubject needs to mint for it. Only VerifySubjectToken makes
// one, and only one it accepted (a nil error) can be minted for; a refused
// one names its subject, once the signature is verified, for the refusal's
// log line alone.
type ExchangeSubject struct {
	claims         jwt.MapClaims
	sub            string
	kind           kdexv1alpha1.SubjectKind
	bindingSubject BindingSubject
	actorAud       string
	// priorActors is the subject_token's own act chain (priorActorChain),
	// nil when it has none: the exchanged token nests it beneath actorAud.
	priorActors map[string]any
	expiresAt   time.Time
	accepted    bool
}

// Subject is the subject_token's verified subject, for logs; empty when the
// token was refused before its signature verified.
func (s ExchangeSubject) Subject() string { return s.sub }

// VerifySubjectToken runs every check on a token-exchange subject_token that
// does not depend on the target: signature, issuer and expiry; that it is a
// genuine, unattenuated FAT; that its own actor chain is well formed and
// short enough to extend (priorActorChain, #334); the subject-kind veto
// (#255); the subject's revocation cutoff (#257); and the binding subject the
// exchange resolves on. A refusal is an "invalid subject_token" error, and a
// fault on this host's side is ErrServerError.
func (e *Exchanger) VerifySubjectToken(ctx context.Context, subjectToken string) (ExchangeSubject, error) {
	if e == nil || !e.config.IsAuthEnabled() {
		return ExchangeSubject{}, fmt.Errorf("%w: auth not enabled", ErrServerError)
	}
	if e.config.ActivePair == nil {
		return ExchangeSubject{}, fmt.Errorf("%w: no active key pair", ErrServerError)
	}

	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(
		subjectToken, claims,
		func(*jwt.Token) (any, error) { return e.config.ActivePair.Private.Public(), nil },
		jwt.WithIssuer(e.config.Issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !tok.Valid {
		return ExchangeSubject{}, fmt.Errorf("invalid subject_token: %w", err)
	}
	exp, err := claims.GetExpirationTime()
	if err != nil || exp == nil {
		return ExchangeSubject{}, fmt.Errorf("invalid subject_token: no expiry")
	}

	sub, _ := claims.GetSubject()
	if sub == "" {
		return ExchangeSubject{}, fmt.Errorf("subject_token has no subject")
	}
	// A refusal from here on names the verified subject, for its log line.
	refused := ExchangeSubject{sub: sub}

	// Only a genuine FAT may be exchanged. Gatekeep the INPUT rather than
	// attenuate the output, so a legitimate function access token still receives
	// the intended fresh re-resolution for the target (the target function's own
	// entitlement checks stay authoritative), while a deliberately-narrowed
	// credential can never be re-inflated to the subject's full authority:
	//   - A bounded-use capability (kdx_cap, minted by mint_token / the REST
	//     /-/capabilities/mint surface) is attenuated + single-use by design;
	//     exchanging it would strip both bounds.
	//   - A host-audience token (a browser session or an OAuth client's) is
	//     not a FAT; its `aud` is the host, not a function, and it carries no
	//     grants (#313). The docstring above has always assumed a FAT's
	//     `aud` is a function -- this enforces it.
	// See kdex-tech/host-manager#206 quad (DI-1 / SEC-1).
	// A FAT the proxy minted for an attenuated credential (a capability, a
	// scope-narrowed token, a resource-bound API token) is refused for the
	// same reason: the exchanged token would carry the subject's full
	// grants. Only the proxy mint sets the marker, and no rule can clear it
	// (sign.ClaimAttenuated). IsAttenuated is both checks. See
	// kdex-tech/host-manager#332.
	if AuthContext(claims).IsAttenuated() {
		return refused, fmt.Errorf("subject_token is attenuated (a capability, or minted for one) and cannot be exchanged")
	}
	// A client_credentials-minted token (including a resource-audience token
	// from the client_credentials + `resource` path) is a from-scratch M2M
	// credential gated by the client's allowed-resources allowlist, NOT a
	// delegable FAT. The clientless exchange path does not consult that
	// allowlist, so allowing such a token as a subject_token would let a client
	// pivot from one allowlisted resource to any registered ExchangeTarget.
	// Only the client_credentials mint stamps grant_type; genuine proxy FATs and
	// exchanged tokens carry none (it is a reservedMintClaim). Reject it.
	if gt, _ := claims["grant_type"].(string); gt == GRANT_TYPE_CLIENT_CREDENTIALS {
		return refused, fmt.Errorf("subject_token minted via client_credentials is not exchangeable")
	}
	// A genuine FAT carries exactly ONE audience -- the target function, never the
	// host. Gate positively and fail CLOSED: reject an absent/empty, multi-valued,
	// or host-valued `aud`, and refuse the exchange outright if this host has no
	// configured audience to compare against (a degenerate misconfiguration, not a
	// licence to skip the check). See the #206 quad re-review (RR-3).
	auds, _ := claims.GetAudience()
	if e.config.Audience == "" {
		return refused, fmt.Errorf("%w: token exchange requires a configured host audience", ErrServerError)
	}
	if len(auds) != 1 || auds[0] == e.config.Audience {
		return refused, fmt.Errorf("subject_token is not a function access token")
	}

	// The calling function is the subject_token's audience (the FAT aud).
	actorAud := ""
	if len(auds) > 0 {
		actorAud = auds[0]
	}
	// The actors the calling function acted for, which the exchanged token
	// nests beneath it (#334). They come only from this token's verified
	// claims, which only the mint sets (act is reserved), never from the
	// request.
	priorActors, err := priorActorChain(claims)
	if err != nil {
		return refused, fmt.Errorf("invalid subject_token: %w", err)
	}

	// Resolve the SAME grants a normal FAT mint carries -- static
	// role roles/entitlements PLUS the data-driven backend Lookup claims -- so a
	// chained B-to-B call is not under-granted relative to a direct call. Signing
	// through the host ClaimMappings mapper (below) then folds a backend/mapper
	// grant into entitlements exactly as the proxy FAT and refresh mints do.
	// See kdex-tech/host-manager#206 quad (DI-2).
	// The binding key is never resolved from the FAT's own claims: a FAT is
	// mapper-shaped, so its `email` may be the host's output (#311). A User
	// binds instead on the key the user's last login or refresh recorded,
	// else the sub, as the PAT the FAT may have come from does
	// (RecordedBindingSubject, #312). The kind is the one the FAT carries,
	// and the exchanged token carries it on (#255).
	kind := e.ContextSubjectKind(AuthContext(claims))
	// The veto (#255): a FAT whose kind current config contradicts (its
	// client since removed, or a User named like a client), or issued before
	// its client's last removal or re-add, is an invalid subject_token,
	// answered as one: not an ErrServerError.
	if err := e.VetoCredential(sub, kind, issuedAtOf(AuthContext(claims)), SiteTokenExchange); err != nil {
		return refused, fmt.Errorf("invalid subject_token: %w", err)
	}
	// The revocation cutoff (#257): a FAT that authenticated at or before
	// its subject was revoked on this host (/-/apitokens/revoke with all)
	// must not mint a fresh credential past the cutoff, as an authorization
	// code or an API key from that session may not. It is refused as the
	// veto refuses; a store that cannot be read is this host's fault (#332).
	revoked, err := e.config.CredentialPredatesRevocation(ctx, AuthContext(claims))
	if err != nil {
		return refused, fmt.Errorf("%w: could not check the subject's revocation: %v", ErrServerError, err)
	}
	if revoked {
		return refused, fmt.Errorf("invalid subject_token: it predates the subject's revocation")
	}
	bs, err := e.RecordedBindingSubject(sub, kind, SiteTokenExchange)
	if err != nil {
		return refused, fmt.Errorf("invalid subject_token: %w", err)
	}
	return ExchangeSubject{
		claims:         claims,
		sub:            sub,
		kind:           kind,
		bindingSubject: bs,
		actorAud:       actorAud,
		priorActors:    priorActors,
		expiresAt:      exp.Time,
		accepted:       true,
	}, nil
}

// priorActorChain reads a verified subject_token's own act claim: the chain
// of functions that exchanged their way to it, the most recent outermost
// (RFC 8693 §4.1). It returns nil when the token has none (a proxy FAT), and
// an error when the chain is not a nest of objects that each name an actor
// in a non-empty string sub, or is already maxActorChainDepth deep, so the
// exchanged token's would be deeper. Only the mint sets act, so a malformed
// one is refused rather than dropped or repaired. The chain is rebuilt from
// each actor's sub alone, which is all the mint ever writes, and the walk
// stops at the cap, so a hostile token cannot make it long.
func priorActorChain(claims jwt.MapClaims) (map[string]any, error) {
	raw, present := claims["act"]
	if !present {
		return nil, nil
	}
	var actors []string
	for {
		if len(actors) >= maxActorChainDepth-1 {
			return nil, fmt.Errorf("its actor chain is deeper than %d, the most an exchange may extend", maxActorChainDepth-1)
		}
		link, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("its act claim is not an actor object")
		}
		sub, _ := link["sub"].(string)
		if sub == "" {
			return nil, fmt.Errorf("its act claim names no actor")
		}
		actors = append(actors, sub)
		if raw, present = link["act"]; !present {
			break
		}
	}
	var chain map[string]any
	for _, sub := range slices.Backward(actors) {
		link := map[string]any{"sub": sub}
		if chain != nil {
			link["act"] = chain
		}
		chain = link
	}
	return chain, nil
}

// ExchangeForSubject mints the token-exchange token for a subject_token
// VerifySubjectToken accepted, addressed to target: the subject's
// re-resolved grants, checked against target's function grant, living
// FunctionTokenTTL and never past the subject_token (ExchangeSubjectToken).
//
// A target whose tokenExchange.from does not admit the calling function
// (ExchangeTarget.ExchangeFrom, matched on the subject_token's audience) is
// refused with ErrTargetNotPermitted, the grant refusal, before the subject
// is resolved (#334 item 6). The error names the source audience and the
// target, for the token endpoint's V(1) line. A source function that is not
// Ready (building, mid-rollout) contributes no audience to ExchangeFrom, so
// its still-valid FATs are refused until it is Ready again: the allowlist
// fails closed.
//
// It is the single enforcement point of tokenExchange.from, the grant check
// and the backend-claim consent rule (consentedBackendClaims) for a token
// exchange: any new caller that mints an exchanged token must go through
// it, never around it. Today handleTokenExchange (oauth2.go) is its only
// caller outside ExchangeSubjectToken, which wraps it; client_credentials
// mints through LoginClientResource, which reads no ExchangeFrom.
func (e *Exchanger) ExchangeForSubject(subject ExchangeSubject, target ExchangeTarget) (TokenSet, error) {
	if !subject.accepted || subject.sub == "" {
		return TokenSet{}, fmt.Errorf("invalid subject_token: not accepted")
	}
	sub, kind, actorAud := subject.sub, subject.kind, subject.actorAud
	if !target.admitsExchangeFrom(actorAud) {
		return TokenSet{}, fmt.Errorf("%w: tokenExchange.from of %s does not admit the source %s",
			ErrTargetNotPermitted, target.Audience, actorAud)
	}
	roles, ents, backend, rerr := e.subjectSigningContext(sub, subject.bindingSubject)
	if rerr != nil {
		return TokenSet{}, fmt.Errorf("%w: failed to resolve entitlements for %s: %v", ErrServerError, sub, rerr)
	}

	signingContext := jwt.MapClaims{
		"sub":            sub,
		"roles":          roles,
		"entitlements":   ents,
		ClaimSubjectKind: string(kind),
	}
	if actorAud != "" {
		// The calling function acts for the subject, and for whatever
		// actors its subject_token names (RFC 8693 §4.1, #334).
		act := map[string]any{"sub": actorAud}
		if subject.priorActors != nil {
			act["act"] = subject.priorActors
		}
		signingContext["act"] = act
	}
	// The exchanged token is the same caller's, so it names the client the
	// subject_token was issued to (#295). The subject_token's signature is
	// verified above and the claim is mint-decided, so it is the mint's.
	clientID, _ := subject.claims[ClaimClientID].(string)
	setClientID(signingContext, clientID)
	// The exchanged token acts under the same scope as its subject_token
	// (#334): scope and scp are copied unchanged, and stay absent when the
	// subject_token has none. Both are reserved, so neither the backend merge
	// below nor a claimMappings rule can set or widen them, and the
	// subject_token's signature is verified, so they are the mint's.
	for _, claim := range []string{ClaimScope, ClaimScp} {
		if v, ok := subject.claims[claim]; ok && v != nil {
			signingContext[claim] = v
		}
	}
	// A subject_token that carries a scope (a FAT minted for a host JWT)
	// acts under that JWT's consent, so the backend's email and profile
	// claims are confined by it as at the proxy (refreshSessionGrants): a
	// hop through a function never gets a claim the user's consent withheld
	// (#334 item 8). One without a scope takes them unconfined, as the PAT
	// does: a user subject_token with no scope can only be a PAT's FAT (scp,
	// no OAuth consent). A scope-less user host JWT acts with no grants and
	// is marked attenuated (refreshSessionGrants), so the FAT minted for it
	// is refused at verification (VerifySubjectToken) and never gets here.
	// consentedBackendClaims is the one rule both sites decide by. The merge
	// skips reservedMintClaims and never overwrites an existing key; the
	// signer's Project then runs the ClaimMappings mapper over the result.
	mergeBackendClaims(signingContext, consentedBackendClaims(backend, AuthContext(subject.claims)))

	// The exchanged token never outlives the subject_token (signForTarget),
	// so a chain of exchanges cannot extend a credential (#332).
	accessToken, lifetime, err := e.signForTarget(signingContext, target, subject.expiresAt)
	if err != nil {
		return TokenSet{}, err
	}

	return TokenSet{AccessToken: accessToken, Subject: sub, ExpiresIn: lifetime}, nil
}

// ResolveSubjectClaims resolves a subject's data-driven backend claims (e.g.
// a backend claim) FRESH and password-lessly for the token bridge, memoized for
// a short window to bound backend load. Returns nil when the identity provider
// can't resolve them (e.g. no http-lookup resolve endpoint wired), so the bridge
// degrades to role-only entitlements. See kdex-tech/host-manager#138.
func (e *Exchanger) ResolveSubjectClaims(subject string) jwt.MapClaims {
	if e == nil || subject == "" {
		return nil
	}
	if e.subjectResolveCache != nil {
		// Bounded, as the live grant resolve's cache calls are, so a slow
		// shared cache degrades this to a Lookup rather than stalling the
		// caller (#313 PERF-3).
		ctx, cancel := context.WithTimeout(context.Background(), grantResolveTimeout)
		raw, found, _, err := e.subjectResolveCache.Get(ctx, subject)
		cancel()
		if err == nil && found && raw != "" {
			var claims jwt.MapClaims
			if json.Unmarshal([]byte(raw), &claims) == nil {
				return claims
			}
		}
	}
	// Optional capability: only the cluster-backed scopeProvider resolves
	// backend claims. Test stubs and other providers simply don't, so the
	// bridge gets nil (role-only) without every InternalIdentityProvider having
	// to implement it.
	// The cached bridge path swallows the resolve error → nil. Identical to the
	// pre-#203 best-effort behaviour for 0/1 configured lookups or when all
	// succeed (the reference deployment is a single HTTP lookup). Only a
	// MULTI-lookup partial outage differs: this now yields nil rather than a
	// partial merge of the healthy lookups — fail-closed (fewer claims, never
	// more). If a multi-lookup deployment ever ships, route this path through the
	// best-effort ResolveClaims instead of ResolveSubjectClaimsLive to restore the merge.
	claims, err := e.ResolveSubjectClaimsLive(subject)
	// A successful answer is cached, an empty one too, so a subject with no
	// backend claims is not looked up on every call (#313 PERF-3); a failed
	// Lookup is not, so the next call retries it.
	if e.subjectResolveCache != nil && err == nil {
		if claims == nil {
			claims = jwt.MapClaims{}
		}
		if payload, merr := json.Marshal(claims); merr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), grantResolveTimeout)
			_ = e.subjectResolveCache.Set(ctx, subject, string(payload))
			cancel()
		}
	}
	return claims
}

// Roles returns the host's KDexRoles with their compiled entitlements, or nil
// when the identity provider cannot list roles (or there is no exchanger yet).
// See kdex-tech/host-manager#231.
func (e *Exchanger) Roles() []RoleInfo {
	if e == nil {
		return nil
	}
	if rl, ok := e.sp.(RoleLister); ok {
		return rl.Roles()
	}
	return nil
}

// Bindings returns the identity provider's binding matcher -- the compiled
// KDexRoleBinding table role resolution itself uses -- or nil when the
// provider has none (or there is no exchanger yet). See
// kdex-tech/host-manager#303.
func (e *Exchanger) Bindings() BindingMatcher {
	if e == nil {
		return nil
	}
	if bm, ok := e.sp.(BindingMatcher); ok {
		return bm
	}
	return nil
}

// ResourcePATAction is the act of every resource PAT (MintResourcePAT). It
// must pass the act rule /-/apitokens/mint and /-/apitokens/revoke enforce
// (host.validAPITokenAction), so that a resource PAT can be revoked by
// metadata like a developer key (#261).
const ResourcePATAction = "mcp"

// MintResourcePAT mints an audience-bound PASETO PAT for an oauth2 protected
// resource. The PAT's aud is the resource URI (RFC 8707); the subject's
// entitlements are NOT baked in — the proxy re-resolves them from the
// subject's KDexRoleBindings at request time. Its subject is the person who
// authorized the resource (an authorization_code or refresh_token grant), so
// it records the kind User (#255).
//
// ttl is the server's choice, not a caller's, so it is capped at the host's
// maximum API token lifetime rather than refused; the returned duration is the
// lifetime actually minted, for expires_in (host-manager#238).
//
// Its act is ResourcePATAction. The audience is checked against the host's
// resource audiences by the token endpoint before this is called.
//
// clientID is the OAuth client the grant authenticated, which the PAT records
// (apitoken.MintClientKey), so the FAT minted for it names that client. The
// PAT's jti is sha256(resource:sub:"mcp"), the same for every client of one
// subject on one resource, so "pat:<jti>" could not tell those clients apart
// (#295).
//
// The mint's revocation-store reads run on ctx, the token request's.
func (e *Exchanger) MintResourcePAT(ctx context.Context, resource, subject, clientID, scope string, ttl time.Duration) (string, time.Duration, error) {
	if e.config.TokenManager == nil {
		return "", 0, fmt.Errorf("no token manager configured")
	}
	ttl = e.config.TokenManager.CapTTL(ttl)
	pat, err := e.config.TokenManager.MintClientKey(ctx, resource, subject, kdexv1alpha1.SubjectKindUser, ResourcePATAction, scope, clientID, ttl)
	return pat, ttl, err
}

// AuthCodeURL is the upstream provider's authorization URL for one browser
// login: its state, PKCE challenge and nonce, plus any prompt or login_hint
// the login asked for (#233, #234).
func (e *Exchanger) AuthCodeURL(req AuthCodeRequest) string {
	if e == nil || !e.config.IsOIDCEnabled() {
		return ""
	}
	opts := slices.Clone(e.oidcAuthCodeOptions)
	if req.Verifier != "" {
		opts = append(opts, oauth2.S256ChallengeOption(req.Verifier))
	}
	if req.Nonce != "" {
		opts = append(opts, oidc.Nonce(req.Nonce))
	}
	if prompt := joinPrompt(e.oidcPrompt, req.Prompt); prompt != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", prompt))
	}
	if req.LoginHint != "" {
		opts = append(opts, oauth2.SetAuthURLParam("login_hint", req.LoginHint))
	}
	return e.oauth2Config.AuthCodeURL(req.State, opts...)
}

func (e *Exchanger) EndSessionURL() (string, error) {
	if e == nil || !e.config.IsOIDCEnabled() {
		return "", nil
	}
	var claims OIDCProviderClaims
	if err := e.oidcProvider.Claims(&claims); err != nil {
		return "", err
	}
	return claims.EndSessionURL, nil
}

// OIDCExchange is what an authorization-code exchange with the upstream IdP
// yielded. UpstreamRefreshToken is empty unless offline access was requested
// AND the provider issued one -- it was previously discarded outright, which
// is the second half of kdex-tech/host-manager#190.
type OIDCExchange struct {
	RawIDToken           string
	UpstreamRefreshToken string
}

// ExchangeCode redeems an upstream authorization code. A browser login passes
// its PKCE verifier as oauth2.VerifierOption.
func (e *Exchanger) ExchangeCode(ctx context.Context, code string, opts ...oauth2.AuthCodeOption) (OIDCExchange, error) {
	if e == nil || !e.config.IsOIDCEnabled() {
		return OIDCExchange{}, fmt.Errorf("OIDC is not configured")
	}

	oauthToken, err := e.oauth2Config.Exchange(ctx, code, opts...)
	if err != nil {
		return OIDCExchange{}, fmt.Errorf("failed to exchange oauth code %w", err)
	}

	// Extract ID Token from oauthToken
	rawIDToken, ok := oauthToken.Extra("id_token").(string)
	if !ok {
		return OIDCExchange{}, fmt.Errorf("no id_token in response")
	}

	return OIDCExchange{
		RawIDToken:           rawIDToken,
		UpstreamRefreshToken: oauthToken.RefreshToken,
	}, nil
}

func (e *Exchanger) ExchangeToken(ctx context.Context, oidcTokens OIDCExchange) (TokenSet, error) {
	if e == nil || !e.config.IsOIDCEnabled() {
		return TokenSet{}, fmt.Errorf("OIDC is not configured")
	}

	// 1. Verify OIDC Token
	idToken, err := e.verifyIDToken(ctx, oidcTokens.RawIDToken)
	if err != nil {
		return TokenSet{}, fmt.Errorf("failed to verify ID token: %w", err)
	}

	var signingContext jwt.MapClaims
	if err := idToken.Claims(&signingContext); err != nil {
		return TokenSet{}, fmt.Errorf("failed to parse claims: %w", err)
	}

	signingContext[ClaimIDP] = IDPOIDC
	// Set, not inherited from the IdP's claims: it marks this token as a
	// browser session, which the DCR consent gate admits (isBrowserSession).
	// The refresh record below carries the same method, so rotation keeps it.
	signingContext[ClaimAuthMethod] = string(AuthMethodOIDC)
	// The kind is this host's to record, never the IdP's: an id_token
	// asserting `knd: Client` must not get a person a client's bindings. It
	// is set below, from the binding subject (#255).
	delete(signingContext, ClaimSubjectKind)
	// A browser login is issued to no OAuth client of this host, so the
	// session names none; an IdP's client_id (its own client, this host) is
	// not ours to carry, and is mint-decided (#295).
	delete(signingContext, ClaimClientID)

	sub, err := signingContext.GetSubject()
	// `err != nil` alone never fired for the case this check was written for.
	// jwt.MapClaims.GetSubject reports a MISSING `sub` as ("", nil) and errors
	// only on a wrong-TYPED one, so "no sub in id_token" was unreachable for
	// an id_token that simply omitted the claim -- the empty string went on to
	// be signed into a host session. OIDC Core 2 makes `sub` mandatory, so an
	// id_token without one is a broken IdP, and the login fails closed rather
	// than minting a session nobody can be attributed to.
	// See sign.ErrSubjectlessCredential.
	if err != nil || sub == "" {
		logf.FromContext(ctx).Error(sign.ErrSubjectlessCredential,
			"the upstream IdP returned an id_token with no `sub`; "+
				"OIDC Core 2 requires one -- fix the IdP or its scope/claims configuration",
			"providerURL", e.config.OIDC.ProviderURL)
		return TokenSet{}, fmt.Errorf("%w: no sub in id_token", sign.ErrSubjectlessCredential)
	}

	// Snapshot what the IdP asserted BEFORE the merges below fold our own
	// roles/entitlements in, so a rotation re-runs the same merge against
	// freshly-resolved internal grants instead of compounding the union it
	// already produced. See kdex-tech/host-manager#189.
	idpClaims := idpClaimSnapshot(signingContext)

	// Role/entitlement resolution keys on the configured binding key, not
	// necessarily `sub`: RoleBindingClaim lets a KDexRoleBinding name a
	// human-authorable claim (e.g. email) instead of the IdP's opaque
	// subject. Identity (idpClaims, GateLogin, enrichAfterGate, and the
	// signed token below) still keys on `sub` unconditionally.
	bs, err := e.userBindingSubject(signingContext, sub, SiteOIDCLogin)
	if err != nil {
		logf.FromContext(ctx).Error(err, "refusing an OIDC login whose subject names a client", "sub", sub)
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event: EventLoginFailed, Subject: sub, AuthMethod: string(AuthMethodOIDC), Reason: err.Error(),
		})
		return TokenSet{Subject: sub}, err
	}
	roles, entitlements, err := e.ResolveInternalRolesAndEntitlements(bs)
	if err != nil {
		return TokenSet{}, err
	}

	signingContext[ClaimSubjectKind] = string(bs.Kind)
	// The context IS the id_token's claims, so there is nothing to replay:
	// only the IdP/internal roles and entitlements union every mint of this
	// person's tokens performs. See kdex-tech/host-manager#311.
	mergeGrants(signingContext, roles, entitlements)

	// 3. Mint the session access token the same way LoginLocal does -- scope
	// filter with the browser-session default, then SignIdentity. This path used
	// a bare Sign, which left the token with no `scope` claim at all while a
	// rotation of the SAME session (mintTokensFromSubject -> SignIdentity) minted
	// one, so a session's claim set changed at its first rotation. (Filing the
	// `scope` claim into a scheme bucket by auth_method is off, see
	// AuthorizationChecker.scopeBuckets, so the scope does not authorize
	// anything here.) See kdex-tech/host-manager#189.
	grantedScopes := applyScopeFilter(signingContext, "", defaultSessionScopes)
	grantedScope := strings.Join(grantedScopes, " ")

	// Enforcing login hooks get a say before anything is minted, exactly as
	// LoginLocal's gate does. ClientID is empty for the same reason the
	// refresh-token claims below leave it empty: this is a browser cookie
	// session, and no client_id exists in this frame. See
	// kdex-tech/host-manager#189 (loginPayload/GateLogin, Task 4) and the
	// same reasoning as LoginLocal's gate on ErrGrantFailure vs ErrServerError.
	if gerr := e.eventDispatcher.GateLogin(ctx, loginPayload(EventLogin, signingContext, sub, "", grantedScope, string(AuthMethodOIDC))); gerr != nil {
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event:      EventLoginFailed,
			Subject:    sub,
			AuthMethod: string(AuthMethodOIDC),
			Reason:     gerr.Error(),
		})
		return TokenSet{Subject: sub}, grantFailuref("login denied: %v", gerr)
	}

	// The enforcing gate may have JIT-provisioned this subject; re-resolve its
	// live backend claims so the first token reflects that, not only a later
	// refresh. No-op unless an enforcing login hook is configured -- this path
	// otherwise never resolves. See kdex-tech/host-manager#206.
	e.enrichAfterGate(signingContext, sub)

	// #215 ask (2): distinguish an id_token that never carried `email` from one
	// where an enforcing login hook supplied it only AFTER the gate. Binding
	// resolution (above) runs BEFORE this enrichment, so if the line above logged
	// claim_present=false while this logs email_present=true, an email-keyed
	// KDexRoleBinding cannot match at login even though /-/state later shows email.
	emailAfterEnrich, _ := signingContext["email"].(string)
	bindingKeyLog.V(2).Info("post-gate claim enrichment (oidc login)",
		"email_present", emailAfterEnrich != "",
		"email_verified_truthy", emailVerifiedTruthy(signingContext))

	accessToken, err := e.config.Signer.SignIdentity(signingContext, grantedScopes)
	if err != nil {
		return TokenSet{}, err
	}

	ts := TokenSet{AccessToken: accessToken, Scope: grantedScope, Subject: sub}

	// 4. Mint the session's refresh token. Without this the OIDC callback
	// produced an access token and nothing else, so the `<cookie>_refresh`
	// cookie both AutoExtendSession branches key on was never written and an
	// OIDC session died at jwt.tokenTTL regardless of refreshTokenTTL /
	// maxSessionAge. ClientID is empty because this is a browser cookie
	// session, which is what the middleware presents on redemption.
	// See kdex-tech/host-manager#189.
	if e.IsRefreshTokenEnabled() {
		ts.RefreshToken, err = e.createRefreshToken(ctx, RefreshTokenClaims{
			AuthMethod:           AuthMethodOIDC,
			IDPClaims:            idpClaims,
			Scope:                grantedScope,
			Subject:              sub,
			UpstreamRefreshToken: oidcTokens.UpstreamRefreshToken,
		})
		if err != nil {
			return TokenSet{Subject: sub}, fmt.Errorf("failed to create refresh token: %w", err)
		}
	}

	// The login is accepted and minted: only now is its binding key the
	// user's last (#312).
	e.recordBindingKey(ctx, sub, bs)
	e.eventDispatcher.NotifyLoginSuccess(ctx, loginPayload(EventLogin, signingContext, sub, "", grantedScope, string(AuthMethodOIDC)))
	return ts, nil
}

// LookupClient resolves a client: an operator-configured one, else a
// dynamically registered one as the current policy allows it. A store failure
// is returned as an error, never as "no such client", so every caller can
// answer it as the server's fault rather than the client's. Reading a DCR
// client may delete it (see below).
func (e *Exchanger) LookupClient(ctx context.Context, clientID string) (AuthClient, bool, error) {
	if e == nil {
		return AuthClient{}, false, nil
	}
	if c, ok := e.config.Clients[clientID]; ok {
		return c, true, nil
	}
	if e.config.DCRStore == nil {
		return AuthClient{}, false, nil
	}
	dc, ok, err := e.config.DCRStore.Get(ctx, clientID)
	if err != nil || !ok {
		return AuthClient{}, false, err
	}
	// Stored grants and redirects are not trusted: a record can predate the
	// current policy. Nothing usable left means no client at all, never an
	// empty (unrestricted) list. See GHSA-hm9g-w2cw-j7gg.
	grants := dcr.FilterGrantTypes(dc.GrantTypes)
	schemes := e.config.DCR.AllowedRedirectSchemes
	if len(schemes) == 0 {
		schemes = dcr.DefaultRedirectSchemes
	}
	redirects := dcr.FilterRedirectURIs(dc.RedirectURIs, schemes)
	if len(redirects) == 0 {
		// Delete rather than hide, so relaxing the policy later does not
		// resurrect the client together with its refresh tokens.
		if derr := e.config.DCRStore.Delete(ctx, clientID); derr != nil {
			logf.FromContext(ctx).Error(derr, "dcr: failed to delete a client with no allowed redirect", "clientID", clientID)
		}
		return AuthClient{}, false, nil
	}
	if len(grants) == 0 {
		return AuthClient{}, false, nil
	}
	return AuthClient{
		ClientID:          dc.ClientID,
		Public:            true,
		RequireConsent:    true,
		RequirePKCE:       true,
		RedirectURIs:      redirects,
		AllowedGrantTypes: grants,
		AllowedScopes:     strings.Fields(dc.Scope),
		Name:              dc.ClientName,
	}, true, nil
}

func (e *Exchanger) GetOIDCClientID() string {
	return e.config.OIDC.ClientID
}

func (e *Exchanger) GetScopesSupported() ([]string, error) {
	if e == nil || !e.config.IsOIDCEnabled() {
		return nil, nil
	}
	var claims OIDCProviderClaims
	if err := e.oidcProvider.Claims(&claims); err != nil {
		return nil, err
	}
	return claims.ScopesSupported, nil
}

func (e *Exchanger) GetTokenTTL() time.Duration {
	return e.config.TokenTTL
}

func (e *Exchanger) IsRefreshTokenEnabled() bool {
	return e != nil && e.refreshTokenCache != nil
}

// RevokeRefreshToken deletes the refresh-token entry identified by
// tokenID from the cache. Idempotent — returns nil if no entry exists.
// Called from logout flows so a stolen `_refresh` cookie value cannot
// be replayed after the user logs out. See kdex-tech/host-manager#84.
//
// It also tears down the #169 grace records that can still replay this
// session, which deleting the refresh token alone does not cover. A grace
// record is keyed by the CONSUMED token id, so after a T1->T2 rotation the
// live record sits under T1 while the cookie holds T2: revoking T2 left
// anyone presenting T1 with the winner's access and ID tokens for the rest
// of the window. T2 is dead so no lineage continues, but logout had gained
// a replay window it did not have before the grace window existed. Both
// keys are therefore removed:
//
//   - tokenID itself, for a logout that presents an already-consumed token
//     (a stale cookie, or a client that raced its own rotation), and
//   - claims.PredecessorID, the key under which THIS token was published --
//     the T1 above.
//
// Grace deletion is best-effort: a failure there must not stop the actual
// revocation, which is what bounds the exposure to the grace window rather
// than the refresh-token TTL.
func (e *Exchanger) RevokeRefreshToken(ctx context.Context, tokenID string) error {
	if !e.IsRefreshTokenEnabled() {
		return nil
	}
	// GetAndDelete rather than Delete: the record has to be read to learn
	// its predecessor, and reading it in the same atomic step keeps the
	// revocation single-shot under concurrent logouts.
	raw, found, _, err := e.refreshTokenCache.GetAndDelete(ctx, tokenID)

	// Mark the id revoked regardless of whether a record was present. When it
	// was NOT, the likely reason is that a concurrent redemption consumed it
	// microseconds ago -- and that redemption may still fail and try to restore
	// it (#172). Deleting alone cannot express "stay dead"; this can.
	// See restoreConsumedRefreshToken.
	if serr := e.refreshTokenCache.Set(
		context.WithoutCancel(ctx), refreshRevokeTombstoneKey(tokenID), "1",
		cache.WithTTL(refreshRevokeTombstoneTTL),
	); serr != nil {
		// Best effort: a missing tombstone degrades to the pre-tombstone
		// behaviour (a racing restore could resurrect the token), never to a
		// failed logout.
		logf.FromContext(ctx).V(1).Info("refresh revocation tombstone not written",
			"cause", serr.Error())
	}

	if e.refreshGraceCache == nil {
		return err
	}
	_ = e.refreshGraceCache.Delete(ctx, tokenID)
	if found {
		if claims, ok := decodeRefreshTokenClaims(raw); ok && claims.PredecessorID != "" {
			_ = e.refreshGraceCache.Delete(ctx, claims.PredecessorID)
		}
	}
	return err
}

// refreshRevokeTombstoneTTL bounds how long a revocation tombstone is kept.
//
// A tombstone only has to outlive an IN-FLIGHT redemption: the #172 restore
// runs in that redemption's own deferred cleanup, so the window between
// consuming a record and restoring it is one request. Five minutes is far
// beyond any such request (the inbound write deadline is 60s by default) while
// keeping the entries short-lived — they exist only for tokens that were
// explicitly revoked.
const refreshRevokeTombstoneTTL = 5 * time.Minute

// refreshRevokeTombstoneKey namespaces a tombstone away from live refresh
// records in the same cache class. The prefix contains a character rand.Text()
// never emits, so a tombstone can never collide with a real token id.
func refreshRevokeTombstoneKey(tokenID string) string {
	return "revoked:" + tokenID
}

// createRefreshToken is the internal helper that stores a refresh token in the cache.
func (e *Exchanger) createRefreshToken(ctx context.Context, claims RefreshTokenClaims) (string, error) {
	now := time.Now()
	claims.IssuedAt = now.Unix()
	if claims.OriginalIssuedAt == 0 {
		claims.OriginalIssuedAt = claims.IssuedAt
	}
	claims.ExpiresAt = now.Add(e.refreshTokenTTL).Unix()

	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal refresh token claims: %w", err)
	}

	tokenID := rand.Text()
	if err := e.refreshTokenCache.Set(ctx, tokenID, string(payload)); err != nil {
		return "", fmt.Errorf("failed to store refresh token: %w", err)
	}

	return tokenID, nil
}

// clientSigningContextFailure wraps a buildClientSigningContext error with
// whether clientID had already been vouched (client looked up + secret
// matched) at the point of failure. This is exactly the #158 distinction
// LoginClient's callers need: a vouched-but-then-rejected client (bad scope,
// resolver failure, sign failure) is reported as the TokenSet's Subject; an
// unvouched one (deployment/config not ready, unknown client_id, wrong
// secret) is not, because an unauthenticated caller can assert any
// client_id and an audit log that cannot tell an asserted identity from a
// verified one is worse than one that stays silent. Error/Unwrap delegate to
// the wrapped error so its message and errors.Is(..., ErrServerError) chain
// are unaffected by this wrapper -- callers unwrap it and return the
// original error, never this type, to callers of LoginClient/
// LoginClientResource.
type clientSigningContextFailure struct {
	err     error
	vouched bool
}

func (f *clientSigningContextFailure) Error() string { return f.err.Error() }
func (f *clientSigningContextFailure) Unwrap() error { return f.err }

// buildClientSigningContext authenticates the client and builds the signing
// context (sub/azp/scope/roles/entitlements) shared by the host-audience
// client_credentials mint (LoginClient) and the resource-audience mint
// (LoginClientResource). It does NOT sign.
func (e *Exchanger) buildClientSigningContext(ctx context.Context, clientID, clientSecret, scope string) (jwt.MapClaims, string, error) {
	if e == nil {
		// Deployment/config facts, not anything the client presented. See
		// kdex-tech/host-manager#168 review round 2.
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf("%w: auth not configured", ErrServerError)}
	}

	if !e.config.IsM2MEnabled() {
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf("%w: M2M auth not configured", ErrServerError)}
	}

	client, ok, lerr := e.LookupClient(ctx, clientID)
	if lerr != nil {
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf("%w: client lookup failed: %v", ErrServerError, lerr)}
	}
	if !ok {
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf("invalid client_id")}
	}

	if client.ClientSecret != clientSecret {
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf("invalid client_secret")}
	}

	// The client has now authenticated, so clientID is a vouched subject --
	// every failure returned from here on carries vouched: true. See
	// kdex-tech/host-manager#158.
	failed := func(format string, args ...any) (jwt.MapClaims, string, error) {
		return nil, "", &clientSigningContextFailure{err: fmt.Errorf(format, args...), vouched: true}
	}

	signingContext := jwt.MapClaims{
		"sub":            clientID,
		"azp":            clientID,
		ClaimAuthMethod:  string(AuthMethodOAuth2),
		"grant_type":     GRANT_TYPE_CLIENT_CREDENTIALS,
		ClaimSubjectKind: string(clientBindingSubject(clientID).Kind),
		ClaimClientID:    clientID,
	}

	// Determine granted scopes, filtered by the client's AllowedScopes if configured.
	requestedScopes := strings.Split(scope, " ")
	grantedScopes := []string{}
	for _, s := range requestedScopes {
		if s == "" {
			continue
		}
		if len(client.AllowedScopes) > 0 && !slices.Contains(client.AllowedScopes, s) {
			return failed("scope %s not allowed for this client", s)
		}
		grantedScopes = append(grantedScopes, s)
	}
	grantedScopeStr := strings.Join(grantedScopes, " ")
	if grantedScopeStr != "" {
		signingContext["scope"] = grantedScopeStr
	}

	// Resolve the client's roles/entitlements via the same resolver every other
	// grant type already uses (password -> FindInternal; OIDC login,
	// authorization_code, refresh_token and token exchange ->
	// ResolveInternalRolesAndEntitlements), so a resource-audience token
	// carries an authorization context the function can evaluate (#105). The
	// host-audience token carries none: the host resolves its client live, as
	// this does (#313). The client resolves as a Client, so a binding narrowed
	// to [User] grants it nothing (#255). Gated on requested scope; when no
	// scope is requested, default to including both (mirrors LoginLocal's
	// default-scope set).
	wantRoles := len(grantedScopes) == 0 || slices.Contains(grantedScopes, "roles")
	wantEntitlements := len(grantedScopes) == 0 || slices.Contains(grantedScopes, "entitlements")
	if wantRoles || wantEntitlements {
		roles, entitlements, rerr := e.ResolveInternalRolesAndEntitlements(clientBindingSubject(clientID))
		if rerr != nil {
			// Resolver failure, not a fact about the presented client
			// credentials (already verified above). See #168 round 2.
			return failed("%w: failed to resolve roles/entitlements for client %s: %v", ErrServerError, clientID, rerr)
		}
		if wantRoles {
			signingContext["roles"] = roles
		}
		if wantEntitlements {
			signingContext["entitlements"] = entitlements
		}
	}

	return signingContext, grantedScopeStr, nil
}

// clientTokenSetForContextFailure translates a buildClientSigningContext
// error into the TokenSet/error pair LoginClient and LoginClientResource
// each return, applying the #158 vouched-subject rule uniformly to both.
func clientTokenSetForContextFailure(clientID string, err error) (TokenSet, error) {
	var scf *clientSigningContextFailure
	if errors.As(err, &scf) {
		if scf.vouched {
			return TokenSet{Subject: clientID}, scf.err
		}
		return TokenSet{}, scf.err
	}
	// Defensive: buildClientSigningContext always wraps its errors in
	// clientSigningContextFailure; this branch should be unreachable.
	return TokenSet{}, err
}

func (e *Exchanger) LoginClient(ctx context.Context, clientID, clientSecret, scope string) (TokenSet, error) {
	signingContext, grantedScopeStr, err := e.buildClientSigningContext(ctx, clientID, clientSecret, scope)
	if err != nil {
		return clientTokenSetForContextFailure(clientID, err)
	}

	accessToken, err := e.config.Signer.SignIdentityUnscoped(signingContext)
	if err != nil {
		return TokenSet{Subject: clientID}, fmt.Errorf("%w: failed to sign access token: %v", ErrServerError, err)
	}

	// client_credentials does not issue refresh tokens (M2M flows re-authenticate directly).
	return TokenSet{
		AccessToken: accessToken,
		Scope:       grantedScopeStr,
		Subject:     clientID,
	}, nil
}

// LoginClientResource is LoginClient signed for a peer resource's audience
// instead of the host: the SAME authenticated client identity + re-resolved
// authority (buildClientSigningContext), addressed to targetAudience so a
// confidential client can call a peer function without an RFC 8693 exchange.
// The caller (token handler) has already checked the resource against the
// client's AllowedResources gate and resolved targetAudience solely from
// ExchangeTargets[resource] (internal functions included) -- AllowedResources authorizes the request, it
// plays no part in resolving the audience. No `act` -- the client is itself
// the subject.
//
// AllowedResources is the operator's allowlist, not the function's grant: the
// client's resolved entitlements must also pass the target's function grant
// (target.Permits), as the proxy requires of every caller, or the mint is
// refused with ErrTargetNotPermitted (#332).
func (e *Exchanger) LoginClientResource(ctx context.Context, clientID, clientSecret, scope string, target ExchangeTarget) (TokenSet, error) {
	signingContext, grantedScopeStr, err := e.buildClientSigningContext(ctx, clientID, clientSecret, scope)
	if err != nil {
		return clientTokenSetForContextFailure(clientID, err)
	}
	// The client's grants are its KDexRoleBindings only: it takes no
	// backend Lookup claims (takesBackendLookup), here as at the proxy, so
	// the mint never waits on a Lookup backend that is itself this client.
	accessToken, lifetime, err := e.signForTarget(signingContext, target, time.Time{})
	if err != nil {
		return TokenSet{Subject: clientID}, err
	}

	return TokenSet{
		AccessToken: accessToken,
		Scope:       grantedScopeStr,
		Subject:     clientID,
		ExpiresIn:   lifetime,
	}, nil
}

func (e *Exchanger) LoginLocal(ctx context.Context, username, password, scope, clientID string, authMethod AuthMethod) (TokenSet, error) {
	if e == nil || !e.config.IsAuthEnabled() {
		// Deployment/config fact, not anything the client presented. See
		// kdex-tech/host-manager#168 review round 2.
		return TokenSet{}, fmt.Errorf("%w: local auth not configured", ErrServerError)
	}

	signingContext, source, err := e.findInternalWithSource(username, password)
	if err != nil {
		// Credentials did not resolve, so there is no vouched subject to
		// report. The handler still logs `username`, which is the only
		// identity handle that exists at this point.
		//
		// Deliberately NOT marked ErrServerError, even though #168 round
		// 2's review flagged this as "the httpLookup dial case": this same
		// return value ALSO carries genuinely client-caused rejections.
		// scopeProvider.FindInternal (roles.go) folds a lookup's transport
		// failure and its explicit "backend says these credentials are
		// wrong" answer into the identical `error` return -- see
		// httpLookup.FindInternal in lookup_http.go, whose `!parsed.OK`
		// branch (an ordinary wrong-password rejection, HTTP 200 from the
		// backend) and its dial/decode failures both surface as `err` here
		// with no way to tell them apart. Marking ErrServerError would
		// turn every routine bad-password ROPC attempt into 500
		// server_error. The classifier's post-#168-round-1 safe default
		// (neither sentinel -> 400 invalid_grant, fixed generic
		// description, cause logged only) already closes the disclosure
		// this was flagged for, without that misclassification cost.
		// Flagged for the repo owner rather than guessed at; see the task
		// report.
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event:      EventLoginFailed,
			Subject:    username,
			LoginName:  username,
			AuthMethod: string(authMethod),
			Reason:     err.Error(),
		})
		return TokenSet{}, err
	}

	// FAIL CLOSED before anything is minted. The credential source vouched for
	// this login; if it did so without naming a subject, that is an operator
	// misconfiguration and the login is refused rather than half-succeeding.
	//
	// The check is HERE, and not left to the signer, because this is the only
	// frame that still knows WHICH source answered -- the log can name the
	// thing to fix (`sp.Type()` is the subject Secret store, LDAP, or the
	// http lookup) instead of reporting a signature that did not happen. The
	// signer refuses too (sign.Signer.Project / SignProjected); that is the
	// invariant, this is the diagnosis.
	//
	// It is ErrServerError because it is one: no password the caller could
	// type would make a Secret grow a `sub` key. See
	// sign.ErrSubjectlessCredential for the two sources that produce this.
	sub, serr := signingContext.GetSubject()
	if serr != nil || sub == "" {
		logf.FromContext(ctx).Error(sign.ErrSubjectlessCredential,
			"the credential source vouched for this login but named no subject; "+sign.SubjectlessRemedy,
			"username", username, "authMethod", string(authMethod))
		// No subject was vouched for, so the typed name is all there is.
		return TokenSet{Subject: username},
			fmt.Errorf("%w: %w", ErrServerError, sign.ErrSubjectlessCredential)
	}

	// From here the subject is the one the credential store vouched for,
	// `sub`, which can differ from the typed `username` (case, whitespace, an
	// alias). Everything this login mints, its refresh lineage, its results
	// and its events carry `sub`, as the OIDC path does, so one session has
	// one subject (#158, #257); events carry the typed name as login_name.
	failed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: sub}, fmt.Errorf(format, args...)
	}

	if err := e.refuseClientNamedIdentity(sub, username); err != nil {
		logf.FromContext(ctx).Error(err, "refusing a login whose subject names a client", "username", username)
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event: EventLoginFailed, Subject: sub, LoginName: username, AuthMethod: string(authMethod), Reason: err.Error(),
		})
		return failed("%w", err)
	}

	// The credential store establishes identity (sub) but must not set reserved
	// auth-flow / mint-time claims — strip them so a misbehaving backend cannot
	// inject scope/scp/idp/grant_type/exp/… The mint sets auth_method (below) and
	// scope (applyScopeFilter) authoritatively. See kdex-tech/host-manager#140.
	for k := range reservedMintClaims {
		if k == "sub" {
			continue
		}
		delete(signingContext, k)
	}

	switch authMethod {
	case AuthMethodLocal:
		signingContext[ClaimAuthMethod] = string(AuthMethodLocal)
	case AuthMethodOAuth2:
		signingContext[ClaimAuthMethod] = string(AuthMethodOAuth2)
	default:
		return failed("unsupported local login auth method: %s", authMethod)
	}
	// A password login is a person's, whatever the credential store said:
	// the strip above removed any knd it supplied, and a sub naming a client
	// was refused (#243, #255).
	signingContext[ClaimSubjectKind] = string(kdexv1alpha1.SubjectKindUser)
	// The password grant's client; the host's own login form has none (#295).
	setClientID(signingContext, clientID)

	// Determine granted scopes; claim confinement of the scope-controlled
	// families (email/profile/entitlements/roles) happens post-mapper in
	// SignIdentity, so it holds regardless of what ClaimMappings injected — this
	// also closes the latent leak the old pre-mapper strip had. Default to the
	// full identity set when the client requested no scope (local-login default).
	grantedScopes := applyScopeFilter(signingContext, scope, defaultSessionScopes)
	grantedScopeStr := strings.Join(grantedScopes, " ")
	payload := func() EventPayload {
		p := loginPayload(EventLogin, signingContext, sub, clientID, grantedScopeStr, string(authMethod))
		p.LoginName = username
		return p
	}

	// A subject Secret (KDexSubject) is a static, operator-authored account --
	// typically the break-glass admin -- and is exempt from enforcing login
	// hooks. The hook usually fronts a user manager that does not know it,
	// and the login has to keep working exactly when that user manager is
	// down, whatever the hook's failure-mode. It adds no control over these
	// subjects either: whoever can author a subject Secret can author the
	// hook Secret too. See kdex-tech/host-manager#226.
	if source == LookupTypeSecret {
		e.eventDispatcher.NoteGateExempt(payload(), "subject Secret")
	} else {
		// Enforcing login hooks get a say before anything is minted. A deny
		// here is a client-visible refusal of THIS login attempt -- not a
		// failure of our own infrastructure -- so it is reported as
		// ErrGrantFailure (via grantFailuref), which oauthErrorForRedemption
		// maps to RFC 6749 5.2's 400 invalid_grant with the message echoed
		// verbatim. ErrServerError would be wrong here: it maps to 500
		// server_error, which tells a rejected client to retry instead of that
		// the login was refused. See oautherr.go's ErrServerError/
		// ErrGrantFailure doc comments; there is no third sentinel (an
		// "ErrAccessDenied" does not exist in this codebase).
		if gerr := e.eventDispatcher.GateLogin(ctx, payload()); gerr != nil {
			e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
				Event:      EventLoginFailed,
				Subject:    sub,
				LoginName:  username,
				AuthMethod: string(authMethod),
				Reason:     gerr.Error(),
			})
			return TokenSet{Subject: sub}, grantFailuref("login denied: %v", gerr)
		}

		// The enforcing gate may have JIT-provisioned this subject; re-resolve
		// its live backend claims so the first token reflects that, not only a
		// later refresh. FindInternal above already merged the pre-gate Lookup
		// claims, and mergeBackendClaims never overwrites an existing key, so
		// this only ADDS grants that came into existence during the gate.
		// No-op unless an enforcing login hook is configured. Skipped with the
		// gate: no gate, no gate-time provisioning to pick up. See
		// kdex-tech/host-manager#206.
		e.enrichAfterGate(signingContext, sub)
	}

	accessToken, err := e.config.Signer.SignIdentity(signingContext, grantedScopes)
	if err != nil {
		return failed("%w: failed to sign access token: %v", ErrServerError, err)
	}

	var idToken string
	if slices.Contains(grantedScopes, "openid") {
		idTokenContext := make(jwt.MapClaims, len(signingContext))
		maps.Copy(idTokenContext, signingContext)
		idTokenContext["aud"] = clientID
		delete(idTokenContext, "scope")
		idToken, err = e.config.Signer.SignIdentity(idTokenContext, grantedScopes)
		if err != nil {
			return failed("%w: failed to sign id token: %v", ErrServerError, err)
		}
	}

	ts := TokenSet{
		AccessToken: accessToken,
		IDToken:     idToken,
		Scope:       grantedScopeStr,
		Subject:     sub,
	}

	if e.IsRefreshTokenEnabled() {
		ts.RefreshToken, err = e.createRefreshToken(ctx, RefreshTokenClaims{
			AuthMethod: authMethod,
			ClientID:   clientID,
			Scope:      grantedScopeStr,
			Subject:    sub,
		})
		if err != nil {
			return TokenSet{}, fmt.Errorf("%w: failed to create refresh token: %v", ErrServerError, err)
		}
	}

	// A password login has no IdP claims, so its binding key is the sub: it
	// tombstones the record, and the user's last login wins (#312).
	e.recordBindingKey(ctx, sub, BindingSubject{Key: sub, Kind: kdexv1alpha1.SubjectKindUser, Site: SiteLocalLogin})
	e.eventDispatcher.NotifyLoginSuccess(ctx, payload())
	return ts, nil
}

// loginPayload builds the rich EventPayload -- login or session-refresh --
// out of a signing context (LoginLocal/ExchangeToken's for login,
// mintTokensFromSubject's re-resolved one for session-refresh): the
// well-known roles/entitlements claims go into their typed EventPayload
// fields, everything else lands in Claims. `event` selects which of the two
// the caller is building; the shape of the payload is otherwise identical,
// per the design spec ("rich for login/session-refresh").
//
// Coercion reuses AuthContext.GetRoles/GetEntitlements (context.go) rather
// than a new helper. internal/host/mint_token.go has an equivalent
// stringSliceFromClaim, but internal/host imports internal/auth (e.g.
// internal/host/login.go), so importing it back from here would cycle.
// AuthContext is already in this package -- it is literally
// `type AuthContext jwt.MapClaims` -- and its parseToStringArray-backed
// getters do the identical []string/[]any/string coercion, so this reuses
// in-package code instead of duplicating the coercion a second time.
func loginPayload(event EventType, signingContext jwt.MapClaims, subject, clientID, scope, authMethod string) EventPayload {
	p := EventPayload{
		Event:      event,
		Subject:    subject,
		ClientID:   clientID,
		Scope:      scope,
		AuthMethod: authMethod,
		Claims:     make(map[string]any, len(signingContext)),
	}
	ac := AuthContext(signingContext)
	p.Roles, _ = ac.GetRoles()
	p.Entitlements, _ = ac.GetEntitlements()
	for k, v := range signingContext {
		if k == "roles" || k == "entitlements" {
			continue
		}
		p.Claims[k] = v
	}
	return p
}

// RedeemAuthorizationCode validates and exchanges an authorization code for a TokenSet.
func (e *Exchanger) RedeemAuthorizationCode(ctx context.Context, code, clientID, redirectURI, codeVerifier string) (TokenSet, error) {
	if e == nil {
		return TokenSet{}, fmt.Errorf("%w: auth not configured", ErrServerError)
	}

	// 1. Parse and decrypt the JWE
	decrypted, err := e.open(sealPurposeAuthCode, code)
	if err != nil {
		// The presented code itself is malformed -- that is ABOUT the
		// grant, not our infrastructure, so it is safe to SAY SO. The
		// library's own error text is NOT: the ErrGrantFailure allowlist
		// echoes an error's message verbatim to an unauthenticated
		// caller, and its stated invariant is that every such message is
		// an authored constant. go-jose's messages carry no input and no
		// key material today, but a library upgrade that starts quoting
		// the offending input would leak silently with no test failing.
		// The cause goes to the operator log instead, which is where the
		// #168 design puts richer causes. See kdex-tech/host-manager#168.
		if errors.Is(err, errSealParse) {
			logf.FromContext(ctx).V(1).Info("authorization code failed to parse", "cause", err.Error())
			return TokenSet{}, grantFailuref("failed to parse auth code")
		}
		// Same reasoning, same treatment: a caller-presented ciphertext
		// that does not decrypt against our current key is an invalid
		// grant, but only the fixed description goes on the wire.
		logf.FromContext(ctx).V(1).Info("authorization code failed to decrypt", "cause", err.Error())
		return TokenSet{}, grantFailuref("failed to decrypt auth code")
	}

	var claims AuthorizationCodeClaims
	if err := json.Unmarshal(decrypted, &claims); err != nil {
		return TokenSet{}, fmt.Errorf("%w: failed to unmarshal auth code claims: %v", ErrServerError, err)
	}

	// From here the subject is known and server-vouched: it came out of a
	// JWE we minted and just decrypted with our own block key, so it is not
	// caller-assertable. Every failure below returns it for audit logging --
	// a rejected redemption is exactly when an operator needs to know WHOSE
	// code was rejected. See kdex-tech/host-manager#158.
	failed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: claims.Subject}, fmt.Errorf(format, args...)
	}
	// grantFailed is `failed` for rejections that are genuinely ABOUT the
	// presented grant (expiry, binding mismatches, PKCE): same Subject
	// attribution, but the error classifies as ErrGrantFailure so the token
	// endpoint's classifier echoes the message. "invalid client_id" below
	// deliberately still goes through plain `failed`: it fires only if the
	// client was deleted between the handler's earlier lookup and here, is
	// not one of the enumerated safe categories, and defaults closed.
	grantFailed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: claims.Subject}, grantFailuref(format, args...)
	}

	// 4. Validate.
	if time.Now().Unix() > claims.Exp {
		return grantFailed("authorization code expired")
	}

	if claims.ClientID != clientID {
		return grantFailed("client_id mismatch")
	}

	if claims.RedirectURI != redirectURI {
		return grantFailed("redirect_uri mismatch")
	}

	if err := e.refuseRevokedAuthentication(ctx, claims.Subject, claims.AuthenticatedAt); err != nil {
		return failed("%w", err)
	}

	client, ok, lerr := e.LookupClient(ctx, clientID)
	if lerr != nil {
		return failed("%w: client lookup failed: %v", ErrServerError, lerr)
	}
	if !ok {
		return failed("invalid client_id")
	}

	// PKCE verification
	if client.RequirePKCE && claims.CodeChallenge == "" {
		return grantFailed("PKCE is required for this client")
	}

	if claims.CodeChallenge != "" {
		if codeVerifier == "" {
			return grantFailed("code_verifier is required for PKCE")
		}

		// Only S256 is accepted. Pre-#96 the `plain` and empty-method
		// branches made code-verifier verification a literal string
		// compare against the unhashed challenge, allowing an attacker
		// who could intercept the code to redeem it with any matching
		// verifier of their choosing — a PKCE downgrade. RFC 7636
		// §4.2 has considered plain unsafe since 2015.
		if claims.CodeChallengeMethod != PKCE_METHOD_S256 {
			return grantFailed("unsupported code_challenge_method: only S256 is accepted")
		}
		h := sha256.Sum256([]byte(codeVerifier))
		challenge := base64.RawURLEncoding.EncodeToString(h[:])
		if challenge != claims.CodeChallenge {
			return grantFailed("invalid code_verifier")
		}
	}

	// 5. Single-use enforcement (RFC 6749 §10.5). Atomic GetAndDelete
	// closes the concurrent-redeem race that the pre-#71 Get-then-
	// Delete pair left open: two simultaneous redemptions of the same
	// code would both pass Get before either reached Delete. With
	// GetAndDelete only one caller observes found=true; the loser is
	// rejected as a replay. Skipped only when no cache is configured.
	// See kdex-tech/host-manager#65 (single-use) and #71 (atomicity).
	if e.authCodeCache != nil {
		if claims.JTI == "" {
			// Pre-#65 codes have no JTI; treat as already-consumed
			// rather than honour them — the upgrade window is the
			// 10-minute code expiry, well under the typical deploy
			// rollout.
			return grantFailed("authorization code already consumed or expired")
		}
		_, found, _, err := e.authCodeCache.GetAndDelete(ctx, claims.JTI)
		if err != nil {
			return failed("%w: failed to check auth code consumption: %v", ErrServerError, err)
		}
		if !found {
			// Replay, or a legitimate code past its window. Either way the
			// subject is the operationally interesting part.
			return grantFailed("authorization code already consumed or expired")
		}
	}

	// 6. Mint tokens — subject is known from the decrypted code claims.
	return e.mintTokensFromCode(ctx, claims)
}

// RedeemRefreshToken validates and consumes a refresh token (one-time use / rotation),
// then returns a fresh TokenSet including a rotated refresh token.
// The results are NAMED so the #172 compensating restore can inspect the
// error this call is actually returning. Nothing else depends on the names.
// refuseRevokedAuthentication refuses a grant (a refresh lineage, an
// authorization code) for sub that authenticated at authenticatedAt (Unix
// seconds), at or before sub was revoked (/-/apitokens/revoke with all): it
// would otherwise mint credentials, resource PATs included, past the cutoff.
// The error is a grant failure, or a server error when the revocation store
// cannot be read. kdex-tech/host-manager#257.
func (e *Exchanger) refuseRevokedAuthentication(ctx context.Context, sub string, authenticatedAt int64) error {
	tm := e.config.TokenManager
	if tm == nil {
		return nil
	}
	revoked, err := tm.SubjectRevokedSince(ctx, sub, time.Unix(authenticatedAt, 0))
	if err != nil {
		return fmt.Errorf("%w: subject revocation check failed: %v", ErrServerError, err)
	}
	if revoked {
		return grantFailuref("session revoked")
	}
	return nil
}

func (e *Exchanger) RedeemRefreshToken(ctx context.Context, tokenID, clientID string) (_ TokenSet, err error) {
	if !e.IsRefreshTokenEnabled() {
		// This is a server misconfiguration (refresh tokens were never set
		// up), not a fact about the presented token — the client did
		// nothing wrong. See kdex-tech/host-manager#168 review round 2.
		return TokenSet{}, fmt.Errorf("%w: refresh token storage not configured", ErrServerError)
	}

	// Atomic GetAndDelete is what makes rotation actually single-use
	// under concurrent redemptions. Pre-#71 the Get-then-Delete pattern
	// let two simultaneous redemptions of the same refresh token both
	// pass Get before either reached Delete; both then minted parallel
	// session lineages that rotation never detected.
	raw, found, _, err := e.refreshTokenCache.GetAndDelete(ctx, tokenID)
	if err != nil {
		return TokenSet{}, fmt.Errorf("%w: failed to read refresh token: %v", ErrServerError, err)
	}
	if !found {
		// A concurrent caller may have won the rotation microseconds ago.
		// Replay its result rather than failing this one (#169). A non-nil
		// graceErr is already fully classified by replayFromGrace: either
		// ErrServerError (the grace cache itself is unreadable/corrupt, or
		// our own poll was canceled -- OUR infrastructure, not a fact
		// about the presented token) or a grantFailuref client_id mismatch
		// (see below) -- so it is safe to return verbatim either way.
		// `replayed` carries Subject attribution on the mismatch path
		// (#158) and is the zero value on every other error path, so
		// returning it alongside graceErr is correct for both.
		replayed, ok, graceErr := e.replayFromGrace(ctx, tokenID, clientID)
		if graceErr != nil {
			return replayed, graceErr
		}
		if ok {
			return replayed, nil
		}
		// Before declaring the grant dead, check whether the record came BACK
		// while we were polling. #169 documents concurrent bursts of 4-5 as
		// routine; when the winner of such a burst fails with ErrServerError,
		// #172 restores the record -- but the losers are already past their own
		// GetAndDelete and see only a cleared marker. Telling them
		// invalid_grant makes standard OAuth clients discard a credential that
		// is demonstrably live, defeating that compensation for every caller
		// but one.
		//
		// A restored record means the failure was OURS and is retryable, so it
		// is classified as such rather than as a fact about the grant.
		if _, restored, _, gerr := e.refreshTokenCache.Get(ctx, tokenID); gerr == nil && restored {
			return TokenSet{}, fmt.Errorf(
				"%w: a concurrent redemption of this refresh token failed and was rolled back; retry",
				ErrServerError)
		}

		// This is the literal kdex-tech/host-manager#168 reproduction: a
		// dead/unknown refresh token is squarely ABOUT the presented grant,
		// so it is marked safe to describe.
		return TokenSet{}, grantFailuref("refresh token not found or expired")
	}

	var claims RefreshTokenClaims
	if err := json.Unmarshal([]byte(raw), &claims); err != nil {
		return TokenSet{}, fmt.Errorf("%w: failed to parse refresh token: %v", ErrServerError, err)
	}

	// The record parsed, so it is genuinely ours and genuinely restorable.
	// GetAndDelete already consumed it -- that ordering is what makes
	// rotation single-use (#71) and is deliberately NOT reordered -- so an
	// infrastructure failure from here on would destroy a live session: the
	// caller gets a 500 (retryable), retries with the same token, and is
	// told 400 invalid_grant (re-authorize). One transient blip logs the
	// user out. Put the record back on exactly the ErrServerError paths.
	//
	// Armed only AFTER a successful unmarshal, which is what excludes the
	// unparseable-record case: restoring bytes that just failed to parse
	// guarantees the same failure on every future redemption for the rest
	// of the term, where dropping them costs one re-authorization and
	// self-heals. The three grant failures below are excluded by the
	// ErrServerError gate itself -- they are legitimate consumptions.
	//
	// Safe against #71 because no ErrServerError return exists downstream
	// of a successful createRefreshToken (publishToGrace failing is logged,
	// not returned), so a restored predecessor can never coexist with a
	// live successor. TestRedeemRefreshToken_SuccessfulRotationDoesNotRestore
	// fails if that ever stops being true.
	//
	// The restore runs BEFORE the marker is cleared so a concurrent loser
	// is never told "nothing is happening" about a token that is already
	// live again. See kdex-tech/host-manager#172.
	published := false
	defer func() {
		if errors.Is(err, ErrServerError) {
			e.restoreConsumedRefreshToken(ctx, tokenID, raw, claims)
		}
		if !published {
			e.clearGraceInFlight(ctx, tokenID)
		}
	}()

	// The stored record is ours, so from here the subject is known and
	// server-vouched. Carry it on every rejection below -- these are the
	// cases an operator most needs attributed (a client stuck refreshing
	// against the wrong client_id, a session hitting its absolute cap).
	// See kdex-tech/host-manager#158.
	failed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: claims.Subject}, fmt.Errorf(format, args...)
	}
	// grantFailed is `failed` for rejections genuinely ABOUT the presented
	// grant; see the identical comment in RedeemAuthorizationCode above.
	grantFailed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: claims.Subject}, grantFailuref(format, args...)
	}

	// The token is consumed and its record is known-good: mark it
	// in-flight for the grace window BEFORE the (comparatively slow)
	// validation/minting work below, so a concurrent loser's poll can tell
	// "a rotation for this exact token is under way" from "nothing is
	// happening, don't bother polling" -- the common case of a bogus or
	// already-expired token presented with no concurrent redemption at all
	// (kdex-tech/host-manager#169 fix round 2, cost finding). Cleared again
	// on any rejection below via the deferred cleanup so a loser's poll
	// sees the marker vanish and stops immediately rather than waiting out
	// the full budget for a result that will never come -- the marker
	// never survives long enough to be a second "publish" of anything a
	// rejected redemption produced (that property -- a rejected redemption
	// publishes no RESULT -- is unchanged; see publishToGrace below).
	if err := e.markGraceInFlight(ctx, tokenID, claims.ClientID); err != nil {
		// Optimization only: without the marker a concurrent loser fast-
		// bails to not-found instead of polling out the full budget. Never
		// a wrong answer, so this does not fail the redemption.
		logf.FromContext(ctx).V(1).Info("refresh-grace in-flight marker not written",
			"subject", claims.Subject, "cause", err.Error())
	}

	// Validate expiry (belt-and-suspenders; cache TTL should cover this).
	// The token is already consumed by GetAndDelete above, so we just
	// reject and let the caller re-authenticate. All three rejections below
	// are genuinely ABOUT the presented grant, so they are marked
	// ErrGrantFailure and their message reaches the caller.
	if time.Now().Unix() > claims.ExpiresAt {
		return grantFailed("refresh token expired")
	}

	// Validate absolute session timeout
	if e.maxSessionAge > 0 && time.Since(time.Unix(claims.OriginalIssuedAt, 0)) > e.maxSessionAge {
		return grantFailed("session absolute timeout reached")
	}

	if err := e.refuseRevokedAuthentication(ctx, claims.Subject, claims.OriginalIssuedAt); err != nil {
		return failed("%w", err)
	}

	// Validate the client matches what was issued.
	if claims.ClientID != clientID {
		return grantFailed("refresh token was not issued to this client")
	}

	// A dynamically registered client's session cannot outlive the user's
	// consent: once no redirect the current policy allows for the client
	// holds consent (each Deny revokes one redirect's; it may also expire, or
	// the policy drop the redirect it was given at), the next refresh ends it. A store failure is a server error, so the deferred
	// restore puts the refresh token back instead of logging the user out.
	// A client that no longer resolves (deleted, expired, or dropped by the
	// redirect policy) ends the session too: whether it needs consent cannot
	// be known, so the check is never skipped for it.
	if clientID != "" {
		client, ok, lerr := e.LookupClient(ctx, clientID)
		if lerr != nil {
			return failed("%w: client lookup failed: %v", ErrServerError, lerr)
		}
		if !ok {
			return grantFailed("client is no longer registered")
		}
		if client.RequireConsent {
			held := false
			if e.config.DCRConsent != nil {
				h, cerr := e.config.DCRConsent.HasClient(ctx, claims.Subject, clientID, client.RedirectURIs)
				if cerr != nil {
					return failed("%w: consent lookup failed: %v", ErrServerError, cerr)
				}
				held = h
			}
			if !held {
				return grantFailed("the user's consent for this client is not held")
			}
		}
	}

	// Re-derive the IdP's view of this user rather than replaying the
	// login-time snapshot, when the session holds an upstream refresh token
	// to do it with. This is the only point at which an account disabled,
	// suspended, or stripped of its groups upstream can reach a session that
	// is already established. See kdex-tech/host-manager#190.
	idpClaims := e.lineageIDPClaims(claims)
	upstreamRefreshToken := claims.UpstreamRefreshToken
	if upstreamRefreshToken != "" {
		refreshed, rotatedUpstream, uerr := e.refreshUpstreamClaims(ctx, upstreamRefreshToken, claims.Subject)
		if errors.Is(uerr, errUpstreamGrantRevoked) {
			// The IdP says this grant is dead. Ending the session here is the
			// entire point of holding the upstream token, so this is
			// deliberately NOT the degrade path below: replaying the stored
			// claims would keep a revoked user signed in for the whole of
			// maxSessionAge, which is the exposure #190 set out to close.
			return grantFailed("the identity provider rejected this session: %v", uerr)
		} else if uerr != nil {
			// The IdP is unreachable, or answered something we cannot read.
			// Re-deriving the session is worth having only if a provider
			// outage does not log the whole tenant out at the next hourly
			// rotation, so fall back to the stored claim set -- exactly the
			// #189 behaviour.
			logf.FromContext(ctx).V(1).Info(
				"upstream claim refresh failed; replaying the stored claim set",
				"subject", claims.Subject, "cause", uerr.Error())
		} else {
			idpClaims = refreshed
			upstreamRefreshToken = rotatedUpstream
		}
	}

	// Mint fresh tokens — re-resolves roles/entitlements for freshness.
	//
	// No ErrServerError re-wrap here: mintTokensFromSubject marks its own
	// infrastructure failures, exactly as mintTokensFromCode does, so the
	// classification is a property of the function that knows what failed
	// rather than of this one caller. %w keeps the mark in the chain.
	ts, refreshSigningContext, bs, err := e.mintTokensFromSubject(claims.Subject, claims.ClientID, claims.Scope, claims.AuthMethod, idpClaims)
	if err != nil {
		return failed("failed to mint tokens from refresh: %w", err)
	}

	// Rotate: issue a new refresh token. PredecessorID records the token
	// this one replaced -- the key its grace record lives under -- so
	// RevokeRefreshToken can tear that record down too (see there).
	ts.RefreshToken, err = e.createRefreshToken(ctx, RefreshTokenClaims{
		AuthCodeLineage:      claims.AuthCodeLineage,
		AuthMethod:           claims.AuthMethod,
		ClientID:             claims.ClientID,
		IDPClaims:            idpClaims,
		OriginalIssuedAt:     claims.OriginalIssuedAt,
		PredecessorID:        tokenID,
		Scope:                claims.Scope,
		Subject:              claims.Subject,
		UpstreamRefreshToken: upstreamRefreshToken,
	})
	if err != nil {
		return failed("%w: failed to rotate refresh token: %v", ErrServerError, err)
	}

	// Minted and rotated: record the key the refresh resolved (#312). A
	// refresh that fails above leaves the record as it was. An auth-code
	// lineage's claims were narrowed (lineageIDPClaims), as at redemption.
	e.recordRefreshBindingKey(ctx, claims, bs)

	// Publish the winner's result so any concurrent loser presenting the
	// SAME (now-consumed) tokenID within the grace window replays it
	// instead of minting a second lineage. Only a successful rotation
	// reaches here — a rejected redemption above returns before this
	// point (and its deferred cleanup removes the in-flight marker instead
	// of leaving anything published). See kdex-tech/host-manager#169.
	//
	// The record carries claims.ClientID -- the client the token was
	// ORIGINALLY issued to -- so a loser presenting a different client_id
	// against the same tokenID is rejected by replayFromGrace exactly as
	// the strict `claims.ClientID != clientID` check above would reject
	// it, instead of the grace window handing a live rotating credential
	// to a caller that never owned the session.
	//
	// `published` is gated on the write actually landing. If it did not,
	// the deferred cleanup clears the in-flight marker instead of leaving
	// a Pending record with no result behind it: a stranded marker makes
	// every concurrent loser commit to the full poll budget and still
	// return not-found, for the whole window, and disables the very
	// cleanup written for this case. The winner's own rotation succeeded,
	// so the redemption still returns success -- losing the replay is a
	// degraded #169, not a failed refresh.
	if perr := e.publishToGrace(ctx, tokenID, claims.ClientID, ts); perr != nil {
		logf.FromContext(ctx).V(1).Info("refresh-grace result not published; concurrent refreshes will not replay",
			"subject", claims.Subject, "cause", perr.Error())
	} else {
		published = true
	}

	// session-refresh is async-only (no gate, never blocks the grant). Fired
	// only on this, the actual mint/rotation success path -- not on the
	// #169 replay return above, which hands a concurrent loser the SAME
	// TokenSet the winner already minted and emitted for, so replaying it
	// here would double-report one refresh per concurrent loser.
	//
	// Built via loginPayload from refreshSigningContext -- the SAME
	// re-resolved roles/entitlements/claims mintTokensFromSubject just signed
	// into the new access token, not the stale RefreshTokenClaims snapshot --
	// so session-refresh carries the rich claim set the design spec and
	// README promise ("rich for login/session-refresh"), matching login.
	// ts.RefreshToken is the newly-rotated token's cache key (createRefreshToken
	// returns the id it just wrote), i.e. the new session id succeeding tokenID.
	refreshPayload := loginPayload(EventSessionRefresh, refreshSigningContext, claims.Subject, claims.ClientID, ts.Scope, string(claims.AuthMethod))
	refreshPayload.SessionID = ts.RefreshToken
	e.eventDispatcher.NotifySessionRefresh(ctx, refreshPayload)

	return ts, nil
}

func (e *Exchanger) verifyIDToken(ctx context.Context, rawIDToken string) (*oidc.IDToken, error) {
	if e == nil || !e.config.IsOIDCEnabled() {
		return nil, fmt.Errorf("OIDC is not configured")
	}
	return e.oidcVerifier.Verify(ctx, rawIDToken)
}

// CheckIDTokenNonce verifies an upstream ID token and requires it to carry
// the nonce its login sent, so a token minted for another login cannot finish
// this one (OIDC Core §3.1.3.7, #234).
func (e *Exchanger) CheckIDTokenNonce(ctx context.Context, rawIDToken, nonce string) error {
	idToken, err := e.verifyIDToken(ctx, rawIDToken)
	if err != nil {
		return err
	}
	if nonce == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(nonce)) != 1 {
		return errors.New("id_token nonce does not match the login")
	}
	return nil
}

type OIDCProviderClaims struct {
	EndSessionURL   string   `json:"end_session_endpoint"`
	ScopesSupported []string `json:"scopes_supported"`
}

type AuthorizationCodeClaims struct {
	AuthMethod          AuthMethod `json:"auth_method"`
	ClientID            string     `json:"cid"`
	CodeChallenge       string     `json:"challenge,omitempty"`
	CodeChallengeMethod string     `json:"challenge_method,omitempty"`
	Exp                 int64      `json:"exp"`
	// IDPClaims is the session's identity claims (authCodeIdentityClaims:
	// email family, profile family, the role-binding claim, minus any claim a
	// host ClaimMappings rule writes), narrowed when the /-/authorize handler
	// issues the code and again at redemption for codes issued before that.
	// It is carried so the code-redemption mint can compute the role-binding
	// key (e.g. email) the same way the login and refresh paths do, without a
	// fresh IdP round-trip. omitempty keeps codes for non-OIDC grants
	// unchanged. See kdex-tech/host-manager#311.
	IDPClaims jwt.MapClaims `json:"idpc,omitempty"`
	// JTI is the random per-code identifier used to enforce single-use
	// semantics. Set on mint, looked up + deleted on redeem. See
	// kdex-tech/host-manager#65.
	JTI         string `json:"jti,omitempty"`
	RedirectURI string `json:"uri"`
	// Resource is the RFC 8707 resource indicator supplied by the client
	// during the authorization request. It is encrypted inside the auth
	// code JWE and can be inspected by the token endpoint if needed.
	Resource string `json:"resource,omitempty"`
	Scope    string `json:"scp"`
	Subject  string `json:"sub"`
	// AuthenticatedAt is when the session that authorized the code
	// authenticated (its iat, Unix seconds), so redeeming the code after
	// the subject's revocation is refused like the session itself would
	// be (kdex-tech/host-manager#257). Zero on a code from an older
	// replica, which counts as authenticated before any revocation.
	AuthenticatedAt int64 `json:"auth_at,omitempty"`
}

func (e *Exchanger) CreateAuthorizationCode(ctx context.Context, claims AuthorizationCodeClaims) (string, error) {
	if e == nil {
		return "", fmt.Errorf("auth not configured")
	}

	// 1. Prepare the payload
	// Set expiration if not set (e.g. 10 minutes)
	if claims.Exp == 0 {
		claims.Exp = time.Now().Add(10 * time.Minute).Unix()
	}
	// Random per-code JTI for single-use tracking. Sized so collisions
	// across the issuing host's lifetime are negligible. See #65.
	if claims.JTI == "" {
		jtiBytes := make([]byte, 16)
		if _, err := rand.Read(jtiBytes); err != nil {
			return "", fmt.Errorf("failed to generate auth code jti: %w", err)
		}
		claims.JTI = base64.RawURLEncoding.EncodeToString(jtiBytes)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("failed to marshal auth code claims: %w", err)
	}

	// Register the JTI as "unredeemed" in the consumption cache so
	// RedeemAuthorizationCode can enforce single-use. If no cache is
	// configured we fall back to the pre-#65 stateless behaviour
	// (vulnerable, but compatible with cache-less setups).
	if e.authCodeCache != nil {
		if err := e.authCodeCache.Set(ctx, claims.JTI, "1"); err != nil {
			return "", fmt.Errorf("failed to register auth code jti: %w", err)
		}
	}

	return e.seal(sealPurposeAuthCode, payload)
}

// mintTokensFromCode mints access + id tokens from the claims carried in an authorization code.
// It also creates a refresh token if storage is configured.
// subjectSigningContext resolves the full authorization context for a subject
// used by the non-password subject mints (authorization_code, refresh_token):
// the static KDexRole-derived roles/entitlements PLUS the fresh data-driven
// backend claims that only the credential backend knows.
//
// Roles/entitlements resolve on bs (its Key not necessarily subject, and its
// Kind, #255) because RoleBindingClaim lets a KDexRoleBinding name a
// human-authorable claim (e.g. email) instead of the IdP's opaque sub, exactly
// as the OIDC login path (ExchangeToken) already resolves them. Backend claims always
// resolve on subject: identity (and the credential backend's own Lookup key)
// never moves off sub. A Client takes none (takesBackendLookup): an exchanged
// FAT whose verified kind is Client signs its KDexRoleBindings' grants only.
//
// Folding the backend claims into the PRIMARY mint — upstream of every
// attenuation point — is what lets an OAuth/MCP access token (and everything
// attenuated from it: FAT, mint_token, scope down-scope) carry per-subject
// grants. Password login (LoginLocal) receives the same set for free from
// FindInternal's credential Lookup, so it does not use this. A nil/failed
// resolve degrades to role-only (never more). See kdex-tech/host-manager#140.
func (e *Exchanger) subjectSigningContext(subject string, bs BindingSubject) (roles, entitlements []string, backend jwt.MapClaims, err error) {
	roles, entitlements, err = e.ResolveInternalRolesAndEntitlements(bs)
	if err != nil {
		return nil, nil, nil, err
	}
	if takesBackendLookup(bs) {
		backend = e.ResolveSubjectClaims(subject)
	}
	return roles, entitlements, backend, nil
}

// reservedMintClaims are the claims the mint and signer control
// authoritatively (sign.ReservedClaims): the authoritative user store
// (ResolveClaims / FindInternal), a data-driven backend Lookup and
// ClaimMappings may supplement ANY other claim (roles, entitlements, email,
// custom ...) -- that is the feature -- but never these. A backend-supplied
// `scope` would hijack scope confinement, `sub`/`idp` would rebind identity,
// `act` would stamp a delegation actor, and `iat`/`exp`/`jti`/... are mint-time
// values. The signer drops the same claims from claimMappings output (#211).
// See kdex-tech/host-manager#140 and the #206 quad (SEC-2).
var reservedMintClaims = func() map[string]struct{} {
	reserved := map[string]struct{}{}
	for _, claim := range sign.ReservedClaims() {
		reserved[claim] = struct{}{}
	}
	// The host's own per-request markers: no source may set them (#313,
	// #332).
	for _, claim := range sign.HostMarkerClaims() {
		reserved[claim] = struct{}{}
	}
	return reserved
}()

// grantClaims are the claims the mint resolves for a subject at every mint
// (KDexRoleBindings, backend lookups): never an identity a session carries.
var grantClaims = sign.GrantClaims()

// isMintOwnedClaim reports whether claim is the mint's (reservedMintClaims)
// or a grant (grantClaims). Such a claim is no role-binding key: applyOIDC
// refuses it as RoleBindingClaim (bar the default "sub", which the binding
// resolves from the subject itself), and authCodeIdentityClaims never
// carries it. Binding on `roles` would replay a session's login-time roles
// into every token of its auth-code refresh lineage. See
// kdex-tech/host-manager#311.
func isMintOwnedClaim(claim string) bool {
	_, reserved := reservedMintClaims[claim]
	return reserved || slices.Contains(grantClaims, claim)
}

// mergeBackendClaims folds a subject's data-driven backend claims into the
// signing context, skipping reservedMintClaims and never overwriting a claim
// already set. The subsequent Project runs the host ClaimMappings over the
// enriched context; this code never names a specific backend claim —
// such a claim is only an instance of a mapper input. See
// kdex-tech/host-manager#140.
func mergeBackendClaims(signingContext, backend jwt.MapClaims) {
	for k, v := range backend {
		if _, reserved := reservedMintClaims[k]; reserved {
			continue
		}
		if _, exists := signingContext[k]; !exists {
			signingContext[k] = v
		}
	}
}

// setClientID records the client a token is issued to in its RFC 9068
// client_id claim (ClaimClientID), which Project carries into every FAT. A
// token issued to no client (a browser session: the host's own login form or
// an OIDC login, and the session that refreshes from it) names none, so an
// empty clientID sets nothing. See kdex-tech/host-manager#295.
func setClientID(signingContext jwt.MapClaims, clientID string) {
	if clientID != "" {
		signingContext[ClaimClientID] = clientID
	}
}

// sourcedIdentityProvider is the optional capability of reporting which lookup
// vouched for a credential (scopeProvider.FindInternalWithSource). A provider
// without it reports no source, which keeps every login it vouches for gated.
type sourcedIdentityProvider interface {
	FindInternalWithSource(subject, password string) (jwt.MapClaims, string, error)
}

// findInternalWithSource resolves a credential through e.sp, and also reports
// the vouching lookup's type when e.sp can tell. See kdex-tech/host-manager#226.
func (e *Exchanger) findInternalWithSource(subject, password string) (jwt.MapClaims, string, error) {
	if sp, ok := e.sp.(sourcedIdentityProvider); ok {
		return sp.FindInternalWithSource(subject, password)
	}
	claims, err := e.sp.FindInternal(subject, password)
	return claims, "", err
}

// enrichAfterGate re-resolves a subject's live backend claims AFTER a passing
// enforcing login gate and merges them into the signing context, so a subject the
// gate just provisioned (JIT) is reflected in the FIRST minted token rather than
// only after a later refresh (kdex-tech/host-manager#206). It is a no-op unless an
// enforcing login hook is configured (HasEnforcingLogin): only such a deployment
// can provision during login, so every other mint keeps its pre-#206 backend-call
// profile untouched -- notably ExchangeToken, which otherwise never resolves.
//
// The merge reuses mergeBackendClaims (skips reservedMintClaims, never overwrites
// an existing claim), so a backend response can neither rebind identity nor bypass
// the internal role resolver; the subsequent SignIdentity -> Project runs the host
// ClaimMappings over the enriched context, folding a provisioned custom claim into
// entitlements exactly as subjectSigningContext does for the refresh/authcode
// mints. ResolveSubjectClaims is the cached, fail-to-role-only resolve, so a Lookup
// outage degrades to the pre-gate grants (fewer, never more) rather than failing a
// login the gate already allowed. First-time provisioning (the issue's case) is
// unaffected by the 60s cache; re-provisioning an existing subject within that
// window lags to the next refresh, matching existing resolve semantics.
//
// User-only: both callers are user login gates. It does not ask
// takesBackendLookup, so a caller whose subject may be a Client must not use
// it -- a Client's mint waiting on the Lookup backend is the eum reentrancy
// 0.40.5 removed.
func (e *Exchanger) enrichAfterGate(signingContext jwt.MapClaims, subject string) {
	if e == nil || subject == "" || !e.eventDispatcher.HasEnforcingLogin() {
		return
	}
	mergeBackendClaims(signingContext, e.ResolveSubjectClaims(subject))
}

// applyScopeFilter computes the granted OAuth scope set for a mint from the
// CLIENT-requested scopes (or defaultScopes when none was requested) and records
// it authoritatively in signingContext["scope"]; it does NOT strip claims.
// Confinement of the scope-controlled claim families (email/profile/entitlements/
// roles) happens post-mapper in Signer.SignIdentity, so it holds regardless of what
// ClaimMappings injected. `scope` is a reserved, mint-controlled claim: this
// OVERWRITES (or clears) any value a backend or identity store placed on the
// context, so a user-store-supplied scope can never widen the granted set or the
// advertised scope. openid is returned so the caller can decide id_token
// issuance. See kdex-tech/host-manager#140, #80.
func applyScopeFilter(signingContext jwt.MapClaims, requestedScope string, defaultScopes []string) []string {
	requested := strings.Fields(requestedScope)
	if len(requested) == 0 && len(defaultScopes) > 0 {
		requested = defaultScopes
	}
	// RFC 6749 3.3: "The value of the scope parameter is expressed as a list of
	// space-delimited, case-sensitive strings. The strings are defined by the
	// AUTHORIZATION SERVER." A client SELECTS from the vocabulary the AS defines
	// and publishes as scopes_supported (RFC 8414 2); it cannot invent values.
	//
	// An earlier revision appended every unrecognised requested string to the
	// granted set. Had GetParsedEntitlements filed the signed `scope` claim into
	// the "oauth2" scheme bucket, that would let a client author its own
	// entitlement-shaped string -- e.g. "vector_stores:vs_victim:write" -- and
	// satisfy an oauth2-declared operation requirement its role bindings never
	// granted. What actually prevents that is that scope bucketing is off
	// (AuthorizationChecker.scopeBuckets): this filter covers only the user
	// grants, and the client_credentials scope (buildClientSigningContext) is
	// not filtered against SupportedScopes at all. Narrowing here is explicitly
	// permitted by 3.3 ("MAY fully or partially ignore the scope requested");
	// the granted set is returned to the caller so the 3.3 MUST on reporting
	// the actual scope is satisfiable.
	granted := []string{}
	for _, known := range SupportedScopes {
		if slices.Contains(requested, known) {
			granted = append(granted, known)
		}
	}
	if len(granted) > 0 {
		signingContext["scope"] = strings.Join(granted, " ")
	} else {
		delete(signingContext, "scope")
	}
	return granted
}

func (e *Exchanger) mintTokensFromCode(ctx context.Context, claims AuthorizationCodeClaims) (TokenSet, error) {
	// Resolve the subject's static roles/entitlements AND fresh data-driven
	// backend claims, then fold both into the signing context pre-attenuation
	// (#140). The access token carries no grant claims (SignIdentity, #313):
	// its scope governs which grants the host resolves live for it.
	// The subject is an input here, so it is known before anything can fail.
	// Mint failures (resolver down, signer misconfigured) are precisely the
	// ones worth attributing. See kdex-tech/host-manager#158.
	failed := func(format string, args ...any) (TokenSet, error) {
		return TokenSet{Subject: claims.Subject}, fmt.Errorf(format, args...)
	}

	// Role/entitlement resolution keys on the configured binding key, computed
	// from the identity claims the /-/authorize handler stored in the auth
	// code (narrowed there, and again here for codes issued before that, by
	// authCodeIdentityClaims). For the binding claim this matches the OIDC
	// login path (ExchangeToken), which reads the verified id_token, and the
	// refresh path (mintTokensFromSubject), which reads its replayed snapshot
	// -- so a session bound to an email-keyed KDexRoleBinding at login keeps
	// that role across the authorization-code redemption too. The other
	// claims the login sees (custom IdP claims, a mapper's inputs beyond the
	// identity claims) are not carried, and neither is a claim a ClaimMappings
	// rule writes: if that is the binding claim, the session binds on `sub`.
	// idpClaims is nil when nothing is carried (a non-OIDC grant, or an OIDC
	// user with no identity claims), and resolveBindingKey then degrades to
	// claims.Subject (its historical behavior). See kdex-tech/host-manager#189
	// and #311.
	idpClaims := e.authCodeIdentityClaims(claims.IDPClaims)
	e.logMappedBindingFallback(SiteAuthCode)
	bs, err := e.userBindingSubject(idpClaims, claims.Subject, SiteAuthCode)
	if err != nil {
		return failed("%w", err)
	}
	roles, entitlements, backend, err := e.subjectSigningContext(claims.Subject, bs)
	if err != nil {
		// The subject is already known/vouched (decrypted from our own
		// auth code); this is a role-resolver failure, not anything the
		// client presented. See kdex-tech/host-manager#168 review round 2.
		return failed("%w: failed to resolve roles: %v", ErrServerError, err)
	}

	signingContext := jwt.MapClaims{
		"sub":            claims.Subject,
		ClaimAuthMethod:  string(claims.AuthMethod),
		ClaimSubjectKind: string(bs.Kind),
	}
	setClientID(signingContext, claims.ClientID)
	// The same replay and merge the refresh rotation runs, so a ClaimMappings
	// rule reading `email` sees it on an MCP client's token too (#311). The
	// replay is NOT confined by the granted scope: confinement (SignIdentity)
	// strips the standard claim families a token carries, not the mapper's
	// inputs, so a rule that copies `email` into a custom claim emits it on a
	// token granted no `email` scope. The OIDC login's mapper sees `email` the
	// same way: one rule, one trust level (the host admin's).
	replayIDPClaims(signingContext, idpClaims)
	mergeGrants(signingContext, roles, entitlements)
	mergeBackendClaims(signingContext, backend)

	grantedScopes := applyScopeFilter(signingContext, claims.Scope, nil)
	grantedScopeStr := strings.Join(grantedScopes, " ")

	accessToken, err := e.config.Signer.SignIdentity(signingContext, grantedScopes)
	if err != nil {
		return failed("%w: failed to sign access token: %v", ErrServerError, err)
	}

	var idToken string
	if slices.Contains(grantedScopes, "openid") {
		idTokenContext := make(jwt.MapClaims, len(signingContext))
		maps.Copy(idTokenContext, signingContext)
		idTokenContext["aud"] = claims.ClientID
		delete(idTokenContext, "scope")
		idToken, err = e.config.Signer.SignIdentity(idTokenContext, grantedScopes)
		if err != nil {
			return failed("%w: failed to sign id token: %v", ErrServerError, err)
		}
	}

	ts := TokenSet{
		AccessToken: accessToken,
		IDToken:     idToken,
		Scope:       grantedScopeStr,
		Subject:     claims.Subject,
	}

	if e.IsRefreshTokenEnabled() {
		// The record carries the same claim set this mint replayed, so every
		// rotation resolves roles on the same binding key and hands
		// ClaimMappings the same claims. Without it a rotation re-minted with
		// nil idpClaims and fell back to `sub` (#311).
		ts.RefreshToken, err = e.createRefreshToken(ctx, RefreshTokenClaims{
			AuthCodeLineage: true,
			AuthMethod:      claims.AuthMethod,
			ClientID:        claims.ClientID,
			IDPClaims:       idpClaims,
			Scope:           grantedScopeStr,
			Subject:         claims.Subject,
		})
		if err != nil {
			return TokenSet{}, fmt.Errorf("%w: failed to create refresh token: %v", ErrServerError, err)
		}
	}

	// Minted: record the key the redemption resolved (#312). Its claims
	// were narrowed (authCodeIdentityClaims), so on a host whose
	// claimMappings write the binding claim it records nothing (#313).
	e.recordNarrowedBindingKey(ctx, claims.Subject, bs)
	return ts, nil
}

// mintTokensFromSubject re-mints tokens for a known-authenticated subject (used by the refresh flow).
// It re-resolves roles/entitlements to ensure freshness.
//
// Every failure below is OUR infrastructure — a role resolver that is down,
// a signer that is misconfigured — reached only after the caller has already
// validated the grant, so all three are marked ErrServerError exactly as the
// structurally identical sites in mintTokensFromCode are. This function owns
// that classification rather than leaning on its single caller re-wrapping
// it: the caller's re-wrap was correct but invisible from here, and a second
// caller would have silently reported an outage as invalid_grant. See
// kdex-tech/host-manager#168.
//
// The second return value is the re-resolved signing context (roles,
// entitlements, backend/IdP claims -- the same jwt.MapClaims passed to
// SignIdentity for the returned TokenSet's access token), nil on error. It
// exists so RedeemRefreshToken can build a rich session-refresh event
// payload (loginPayload) out of the SAME re-resolved grant that was actually
// minted, rather than the stale RefreshTokenClaims snapshot -- see the
// design spec's "rich for login/session-refresh".
//
// The third is the binding subject the mint resolved. It records nothing:
// the caller records it once its refresh token has rotated, so a refresh
// that fails after the mint leaves the record as it was (#312).
func (e *Exchanger) mintTokensFromSubject(subject, clientID, scope string, authMethod AuthMethod, idpClaims jwt.MapClaims) (TokenSet, jwt.MapClaims, BindingSubject, error) {
	// As in mintTokensFromCode: subject is an input, so every failure below
	// can be attributed. See kdex-tech/host-manager#158.
	failed := func(format string, args ...any) (TokenSet, jwt.MapClaims, BindingSubject, error) {
		return TokenSet{Subject: subject}, nil, BindingSubject{}, fmt.Errorf(format, args...)
	}

	// Role/entitlement resolution keys on the configured binding key, computed
	// from the replayed idpClaims snapshot exactly as the OIDC login path
	// (ExchangeToken) computes it from the verified id_token -- so a session
	// bound to an email-keyed KDexRoleBinding at login keeps that role across
	// every refresh instead of silently falling back to sub. idpClaims is nil
	// for every non-OIDC grant, for which resolveBindingKey degrades to
	// subject (its historical behavior). See kdex-tech/host-manager#189.
	bs, err := e.userBindingSubject(idpClaims, subject, SiteRefresh)
	if err != nil {
		return failed("%w", err)
	}
	roles, entitlements, backend, err := e.subjectSigningContext(subject, bs)
	if err != nil {
		return failed("%w: failed to resolve roles: %v", ErrServerError, err)
	}

	signingContext := jwt.MapClaims{
		ClaimAuthMethod:  string(authMethod),
		"sub":            subject,
		ClaimSubjectKind: string(bs.Kind),
	}
	// The refresh record's client, so a rotated session names the client the
	// one it replaces did (#295).
	setClientID(signingContext, clientID)

	// Replay what the IdP asserted at login, then union its roles/entitlements
	// with the FRESHLY-resolved internal ones -- the same replay and merge
	// mintTokensFromCode runs (ExchangeToken merges only: its context is the
	// id_token), so a rotated session is claim-identical to
	// the one login minted while internal grants stay live. Empty for every
	// non-OIDC grant, which leaves those paths exactly as they were.
	// See kdex-tech/host-manager#189.
	replayIDPClaims(signingContext, idpClaims)
	mergeGrants(signingContext, roles, entitlements)
	if authMethod == AuthMethodOIDC {
		// Derived, never carried: `idp` is in reservedMintClaims precisely so
		// a stored value cannot rebind the identity provider.
		signingContext[ClaimIDP] = IDPOIDC
	}

	mergeBackendClaims(signingContext, backend)

	grantedScopes := applyScopeFilter(signingContext, scope, nil)
	grantedScope := strings.Join(grantedScopes, " ")

	accessToken, err := e.config.Signer.SignIdentity(signingContext, grantedScopes)
	if err != nil {
		return failed("%w: failed to sign access token: %v", ErrServerError, err)
	}

	var idToken string
	if slices.Contains(grantedScopes, "openid") {
		idCtx := make(jwt.MapClaims, len(signingContext))
		maps.Copy(idCtx, signingContext)
		idCtx["aud"] = clientID
		delete(idCtx, "scope")
		idToken, err = e.config.Signer.SignIdentity(idCtx, grantedScopes)
		if err != nil {
			return failed("%w: failed to sign id token: %v", ErrServerError, err)
		}
	}

	return TokenSet{
		AccessToken: accessToken,
		IDToken:     idToken,
		Scope:       grantedScope,
		Subject:     subject,
	}, signingContext, bs, nil
}

// restoreConsumedRefreshToken puts a consumed refresh record back after the
// redemption failed for an infrastructure reason, so the caller's retry has
// something to succeed against instead of being told its credential is dead.
// See kdex-tech/host-manager#172.
//
// The TTL is the record's REMAINING lifetime, never the default. The
// refresh-token cache is created with TTL: refreshTokenTTL and
// createRefreshToken writes with no explicit option, so a plain Set here
// would silently renew the record for a fresh full term and carry it past
// its original expiry. (The embedded ExpiresAt check on redemption bounds
// the damage to a lingering cache entry rather than a usable token, but the
// entry should not linger either.)
//
// Written on a context detached from the caller's, for the same reason
// graceCacheSet is: the whole point is to compensate for a failed
// redemption, and a client that has already disconnected or timed out is
// precisely the case where the session most needs to survive.
//
// A failed restore degrades to the pre-#172 behaviour -- the session is lost
// -- and is logged rather than returned, so the failure that actually
// happened is what reaches the caller.
func (e *Exchanger) restoreConsumedRefreshToken(ctx context.Context, tokenID, raw string, claims RefreshTokenClaims) {
	if e.refreshTokenCache == nil {
		return
	}
	// A revocation that landed while this redemption held the consumed record
	// must win. RevokeRefreshToken revokes by DELETING, so once we have taken
	// the record there is nothing left for it to delete -- without this check
	// the restore below would silently undo an explicit logout and the session
	// would survive for the rest of its term.
	if _, revoked, _, rerr := e.refreshTokenCache.Get(
		context.WithoutCancel(ctx), refreshRevokeTombstoneKey(tokenID),
	); rerr == nil && revoked {
		logf.FromContext(ctx).V(1).Info(
			"refresh token not restored: it was revoked while the redemption was in flight",
			"subject", claims.Subject)
		return
	}

	remaining := time.Until(time.Unix(claims.ExpiresAt, 0))
	if remaining <= 0 {
		// Already expired: restoring it would only produce a record whose
		// next redemption rejects it anyway.
		return
	}
	if err := e.refreshTokenCache.Set(
		context.WithoutCancel(ctx), tokenID, raw, cache.WithTTL(remaining),
	); err != nil {
		logf.FromContext(ctx).V(1).Info(
			"refresh token not restored after an infrastructure failure; this session is lost and the client must re-authorize",
			"subject", claims.Subject, "cause", err.Error())
	}
}

// idpClaimSnapshot copies the claims an upstream IdP asserted, dropping the
// ones the mint owns authoritatively (reservedMintClaims: the JWT envelope,
// `sub`, and the auth-flow claims a forged value could hijack). What remains
// is stored on the session's refresh-token record so a rotation can reproduce
// the login-time claim set -- including custom claims a host's ClaimMappings
// reads as an INPUT, which nothing else in the refresh path knows about.
// See kdex-tech/host-manager#189.
func idpClaimSnapshot(signingContext jwt.MapClaims) jwt.MapClaims {
	snapshot := make(jwt.MapClaims, len(signingContext))
	for k, v := range signingContext {
		if _, reserved := reservedMintClaims[k]; reserved {
			continue
		}
		snapshot[k] = v
	}
	return snapshot
}

// replayIDPClaims replays an IdP-claims snapshot into a signing context,
// minus reservedMintClaims. The refresh rotation (mintTokensFromSubject) and
// the authorization-code redemption (mintTokensFromCode) run it, then
// mergeGrants, so a host's ClaimMappings sees the login's IdP claims on
// every mint of a person's tokens. The OIDC login (ExchangeToken) does not:
// its signing context already IS the id_token's claims. A nil snapshot is a
// no-op. What the token then CARRIES is decided by the signer's projection
// and scope confinement, not by this. See kdex-tech/host-manager#189 and
// #311.
func replayIDPClaims(signingContext, idpClaims jwt.MapClaims) {
	for k, v := range idpClaims {
		if _, reserved := reservedMintClaims[k]; reserved {
			continue
		}
		signingContext[k] = v
	}
}

// mergeGrants unions the roles/entitlements the signing context holds (the
// IdP's, from the id_token or a replay) with the ones this host resolved for
// the subject. Every mint of a person's tokens runs it -- the OIDC login, its
// refresh and the authorization-code redemption -- after any replay.
func mergeGrants(signingContext jwt.MapClaims, roles, entitlements []string) {
	signingContext["roles"] = mergeIDPList(signingContext["roles"], roles)
	signingContext["entitlements"] = mergeIDPList(signingContext["entitlements"], entitlements)
}

// authCodeIdentityClaims narrows an authorization code's IDPClaims to the
// claims the mint may treat as what the subject's authenticator asserted:
// the signer's identity claims (sign.IdentityClaims) and the configured
// role-binding claim, minus every claim a host ClaimMappings rule writes.
// The snapshot is the SESSION token's claims (oauth2.go AuthorizeHandler),
// not an id_token's, so the rest of it is this host's own output: the roles
// and entitlements it resolved at login and whatever a ClaimMappings rule
// emitted. Carried forward, the replay would union those stale roles into
// every token of the code's refresh lineage, and a replayed mapper output
// would shadow the fresh backend value (mergeBackendClaims never
// overwrites), so a revoked KDexRoleBinding or a changed backend grant would
// outlive itself until maxSessionAge. Both are re-derived at every mint
// instead.
//
// A ClaimMappings target is dropped even when it is an identity claim: the
// mapper runs after the signer copies them, so the session token's value may
// be the host's, and binding roles on it would differ from the OIDC login,
// which binds on the raw id_token. With the binding claim dropped the
// session binds on `sub` (an under-grant; mintTokensFromCode logs why). A
// mint-owned or grant claim (isMintOwnedClaim) is never carried, whatever
// RoleBindingClaim names. nil when nothing is left, so a code from a
// non-OIDC grant stores no IDPClaims. Applied at /-/authorize, at redemption
// and at every refresh of the lineage (RefreshTokenClaims.AuthCodeLineage),
// each against the current mapping set; it is idempotent. See
// kdex-tech/host-manager#311.
func (e *Exchanger) authCodeIdentityClaims(snapshot jwt.MapClaims) jwt.MapClaims {
	carried := sign.IdentityClaims()
	if claim := e.config.OIDC.RoleBindingClaim; claim != "" {
		carried = append(carried, claim)
	}
	mapped := e.config.ClaimMappingTargets()
	var identity jwt.MapClaims
	for _, claim := range carried {
		v, ok := snapshot[claim]
		if !ok {
			continue
		}
		if isMintOwnedClaim(claim) {
			continue
		}
		if _, target := mapped[claim]; target {
			continue
		}
		if identity == nil {
			identity = jwt.MapClaims{}
		}
		identity[claim] = v
	}
	return identity
}

// mappedBindingClaims is the host's Config.bindingClaimsMapped: the claims
// the role-binding key depends on that a ClaimMappings rule writes.
func (e *Exchanger) mappedBindingClaims() []string {
	return e.config.bindingClaimsMapped()
}

// lineageIDPClaims is the claim set a refresh replays from its record. An
// auth-code lineage's claims came from a session token the host's
// ClaimMappings shaped, so they are re-narrowed against the CURRENT mapping
// set, as redemption does: a rule added mid-session takes effect at the next
// refresh (binding on `sub`, logged at V(1)), and the rotated record stores
// the narrowed set. Every other lineage's claims are returned as stored --
// the OIDC login's above all, which binds on the raw id_token by design.
// See kdex-tech/host-manager#311.
func (e *Exchanger) lineageIDPClaims(claims RefreshTokenClaims) jwt.MapClaims {
	if !claims.AuthCodeLineage {
		return claims.IDPClaims
	}
	e.logMappedBindingFallback(SiteRefresh)
	return e.authCodeIdentityClaims(claims.IDPClaims)
}

// logMappedBindingFallback says, at V(1), that an auth-code session binds
// roles on `sub` because a ClaimMappings rule writes a claim its binding key
// depends on (mappedBindingClaims), which authCodeIdentityClaims therefore
// did not carry. Once per redemption or refresh at site, or an operator sees
// only a missing role. Claim names only, never values. A no-op when nothing
// the binding reads is mapped.
func (e *Exchanger) logMappedBindingFallback(site string) {
	mapped := e.mappedBindingClaims()
	if len(mapped) == 0 {
		return
	}
	bindingKeyLog.V(1).Info(
		"the role-binding claim is a claimMappings target, so this authorization-code session binds roles on sub",
		"site", site, "role_binding_claim", e.config.OIDC.RoleBindingClaim, "claims", mapped)
}

// mergeIDPList unions an IdP-asserted roles/entitlements claim with the list
// this host resolved for the same subject. The IdP value arrives as []string
// straight off a freshly-parsed ID token but as []any once it has round-
// tripped through the refresh record's JSON, so both shapes are handled --
// a missed []any would silently drop every IdP-asserted role at the first
// rotation, which is the exact class of failure #189 is about.
func mergeIDPList(idpValue any, internal []string) any {
	switch v := idpValue.(type) {
	case []string:
		return append(slices.Clone(v), internal...)
	case []any:
		merged := make([]string, 0, len(v)+len(internal))
		for _, item := range v {
			if s, ok := item.(string); ok {
				merged = append(merged, s)
			}
		}
		return append(merged, internal...)
	case string:
		return append([]string{v}, internal...)
	default:
		return internal
	}
}

// errUpstreamGrantRevoked marks the one upstream-refresh outcome that must
// END the session rather than degrade it: the IdP answering invalid_grant
// (consent withdrawn, account disabled, token revoked), or handing back an
// id_token for a different subject. Every other failure is the provider being
// unreachable, which must not log the whole tenant out.
// See kdex-tech/host-manager#190.
var errUpstreamGrantRevoked = errors.New("the upstream refresh grant is no longer valid")

// refreshUpstreamClaims spends the session's upstream refresh token to obtain
// a fresh id_token from the IdP, and returns the claim set it asserts NOW
// alongside the refresh token to carry forward. golang.org/x/oauth2 keeps the
// presented token when a provider does not rotate, so the returned value is
// always usable.
func (e *Exchanger) refreshUpstreamClaims(
	ctx context.Context, upstreamRefreshToken, expectSubject string,
) (jwt.MapClaims, string, error) {
	if e.oauth2Config == nil {
		return nil, "", fmt.Errorf("OIDC is not configured")
	}

	token, err := e.oauth2Config.TokenSource(
		ctx, &oauth2.Token{RefreshToken: upstreamRefreshToken},
	).Token()
	if err != nil {
		// RFC 6749 5.2: invalid_grant is the provider stating that THIS grant
		// is no longer usable. Every other failure (transport, 5xx, a
		// malformed body) is an outage and must degrade instead.
		var retrieve *oauth2.RetrieveError
		if errors.As(err, &retrieve) && retrieve.ErrorCode == "invalid_grant" {
			return nil, "", fmt.Errorf("%w: %v", errUpstreamGrantRevoked, retrieve.ErrorCode)
		}
		return nil, "", fmt.Errorf("upstream refresh failed: %w", err)
	}

	// Not every provider returns an id_token on the refresh grant. That is a
	// capability gap, not a revocation, so it degrades to the stored claims.
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return nil, "", fmt.Errorf("upstream refresh returned no id_token")
	}

	idToken, err := e.verifyIDToken(ctx, rawIDToken)
	if err != nil {
		return nil, "", fmt.Errorf("upstream refresh returned an unverifiable id_token: %w", err)
	}

	var refreshed jwt.MapClaims
	if err := idToken.Claims(&refreshed); err != nil {
		return nil, "", fmt.Errorf("upstream refresh id_token claims are unreadable: %w", err)
	}

	// A refreshed id_token naming a different subject would silently rebind
	// this session to another identity -- every downstream check (roles,
	// entitlements, audit) keys on `sub`. Treated as a revocation rather than
	// an outage because degrading is not a safe fallback here: it would mint
	// the session under the OLD subject while the IdP has just told us the
	// grant now belongs to someone else.
	if sub, _ := refreshed.GetSubject(); sub != expectSubject {
		return nil, "", fmt.Errorf(
			"%w: the refreshed id_token names a different subject", errUpstreamGrantRevoked)
	}

	return idpClaimSnapshot(refreshed), token.RefreshToken, nil
}
