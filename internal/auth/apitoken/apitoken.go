package apitoken

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"aidanwoods.dev/go-paseto"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// apitokenLog is the fallback logger for the mint path, which takes no
// context to carry a request-scoped one. ValidateToken has a context and uses
// logf.FromContext so its rejections correlate with the request that carried
// the token.
var apitokenLog = logf.Log.WithName("apitoken")

var (
	instance *KeyPairs
	once     sync.Once
)

// pasetoV4PublicHeader is the fixed protocol header of every v4.public PASETO
// token produced by V4Sign. In white-label (replace) prefixing this header is
// swapped out for the host's brand prefix on the wire and restored before any
// parse, so the bytes handed to the parser are identical to what V4Sign
// produced and the signature is unaffected.
const pasetoV4PublicHeader = "v4.public."

// RevocationHorizon is how long a revocation lasts on a host with no maximum
// API token lifetime. A revocation must outlive every token it revokes, and it
// only revokes tokens issued up to its own timestamp, so a long one blocks no
// key minted afterwards under the same name.
const RevocationHorizon = 10 * 365 * 24 * time.Hour

// RevocationClass is the cache class revocations live in, in the scope that
// survives host generations: a revocation is state a request created, and
// losing it makes a revoked token valid again. See kdex-tech/host-manager#245.
const RevocationClass = "apitoken-revocation-v2"

// RevocationCache returns the revocation store, created with the options every
// caller must agree on. MaxItems 0 means unbounded: the in-memory backend
// would otherwise evict a revocation to make room, which un-revokes a token.
//
// Revocations made before v0.28.0 lived in a cycled class this release no
// longer reads, so a rollback below v0.28.0 is not supported
// (kdex-tech/host-manager#259).
func RevocationCache(cm cache.CacheManager) cache.Cache {
	return cm.GetCache(RevocationClass, cache.CacheOptions{MaxItems: new(0), Uncycled: true})
}

// subjectRevocationPrefix namespaces subject-wide revocations. A jti is bare
// hex, so no jti can collide with a key carrying it.
const subjectRevocationPrefix = "sub:"

// ErrTTLExceedsMax is returned when a mint asks for a lifetime longer than the
// host's KDexHost.spec.auth.apiToken.maxTTL. See kdex-tech/host-manager#238.
var ErrTTLExceedsMax = errors.New("ttl exceeds the host's maximum API token lifetime")

// ErrUnknownSubjectKind is returned when a mint names no subject kind, or one
// this release does not know: a PAT's kind decides which KDexRoleBindings it
// gets, so it is recorded only when it can be enforced. See
// kdex-tech/host-manager#255.
var ErrUnknownSubjectKind = errors.New("api token subject kind is not a known kind")

type TokenData struct {
	Action     string `json:"act"`
	Audience   string `json:"aud"`
	Expiration int64  `json:"exp"`
	IssuedAt   int64  `json:"iat"`
	Issuer     string `json:"iss"`
	JTI        string `json:"jti"`
	KID        string `json:"kid"`
	NotBefore  int64  `json:"nbf"`
	Scope      string `json:"scp"`
	Subject    string `json:"sub"`
	// SubjectKind is the kind of Subject the mint recorded (sign.ClaimSubjectKind).
	// It is "" for a PAT minted before PATs recorded one (LEGACY(#268)).
	SubjectKind kdexv1alpha1.SubjectKind `json:"knd,omitempty"`
	// ClientID is the OAuth client the PAT was issued to (sign.ClaimClientID),
	// recorded only by MintClientKey: an RFC 8707 resource PAT minted at the
	// token endpoint for an authorization_code or refresh_token grant. It is
	// "" for every other PAT (a user-minted API key), which acts as its own
	// client. See kdex-tech/host-manager#295.
	ClientID string `json:"client_id,omitempty"`
}

type KeyPair struct {
	ActiveKey bool
	KeyId     string
	PublicKey *paseto.V4AsymmetricPublicKey
	SecretKey *paseto.V4AsymmetricSecretKey
}

type KeyPairs []*KeyPair

func (p *KeyPairs) ActiveKey() *KeyPair {
	if p == nil {
		return nil
	}
	if len(*p) == 1 {
		return (*p)[0]
	}
	for _, pair := range *p {
		if pair.ActiveKey {
			return pair
		}
	}
	return nil
}

func (p *KeyPairs) GetKey(kid string) (*KeyPair, bool) {
	for _, pair := range *p {
		if pair.KeyId == kid {
			return pair, true
		}
	}
	return nil, false
}

type TokenManager struct {
	activeKey       KeyPair
	issuer          string
	keyPairs        KeyPairs
	maxTTL          time.Duration
	revocationCache cache.Cache
	// revocationHorizon replaces RevocationHorizon when positive. It is a
	// test seam, for revocations that expire within a test.
	revocationHorizon time.Duration
	// now replaces time.Now when set. It is a test seam: two TokenManagers
	// on one store with different clocks are two replicas with clock skew.
	now         func() time.Time
	tokenPrefix string
	// compactions tracks the background compactions RevokeSubject starts,
	// for WaitForCompactions.
	compactions sync.WaitGroup
	// compactMu guards compacting and compactSlots.
	compactMu sync.Mutex
	// compacting holds each subject with a compaction in flight
	// (compactInBackground), so a revoke-all meanwhile marks a rerun
	// instead of starting another.
	compacting map[string]*pendingCompaction
	// compactSlots bounds the subjects compacting at once to
	// maxConcurrentCompactions.
	compactSlots chan struct{}
	// compactionEntryTimeout replaces compactionTimeout when positive. It
	// is a test seam, for an entry phase that times out within a test.
	compactionEntryTimeout time.Duration
	// compactionRun, when set, is called as each compaction run starts,
	// and the func it returns as the run ends. It is a test seam, to count
	// the runs in flight.
	compactionRun func(sub string, cutoff time.Time) (done func())
}

// WaitForCompactions blocks until every compaction RevokeSubject has
// started in the background has finished, reruns included. It is for
// tests, to observe a compacted store deterministically, called after the
// RevokeSubject calls return. Nothing in production calls it: a shutdown
// would need to stop new revoke-alls first, since a Wait racing a new
// compaction's start is a misuse of sync.WaitGroup.
func (tm *TokenManager) WaitForCompactions() {
	tm.compactions.Wait()
}

// clock is the TokenManager's current time: time.Now, or the now seam.
func (tm *TokenManager) clock() time.Time {
	if tm.now != nil {
		return tm.now()
	}
	return time.Now()
}

func APITokenManagerLoader(
	issuer string,
	secrets kdexv1alpha1.Secrets,
	revocationCache cache.Cache,
	devMode bool,
) (*TokenManager, error) {
	filtered := secrets.Filter(func(s corev1.Secret) bool { return s.Annotations["kdex.dev/secret-type"] == "api-key" })
	if !devMode && len(filtered) == 0 {
		return nil, nil
	}

	// reverse sort by creation timestamp
	slices.SortFunc(filtered, func(a, b corev1.Secret) int {
		// Sort to Ascending - oldest to newest
		return a.CreationTimestamp.Compare(b.CreationTimestamp.Time)
	})

	pairs := &KeyPairs{}
	found := false

	for i, secret := range filtered {
		isActive := false
		if secret.Annotations["kdex.dev/active-key"] == "true" {
			isActive = true
		}

		kp, err := LoadKeysFromSecret(&secret, isActive)
		if err != nil {
			return nil, err
		}

		found = true
		*pairs = append(*pairs, kp)

		// make sure only one key is active
		if kp.ActiveKey && i > 0 {
			(*pairs)[i-1].ActiveKey = false
		}
	}

	if found {
		if len(*pairs) > 1 && pairs.ActiveKey() == nil {
			(*pairs)[len(*pairs)-1].ActiveKey = true
		}

		// If only one key, make it active if not already
		if len(*pairs) == 1 && pairs.ActiveKey() == nil {
			(*pairs)[0].ActiveKey = true
		}

		return NewTokenManager(issuer, pairs, revocationCache)
	}

	if devMode {
		return NewTokenManager(issuer, GenerateDevmodeKeyPair(), revocationCache)
	}

	return nil, nil
}

func NewTokenManager(issuer string, keyPairs *KeyPairs, revocationCache cache.Cache) (*TokenManager, error) {
	return &TokenManager{
		issuer:          issuer,
		activeKey:       *keyPairs.ActiveKey(),
		keyPairs:        *keyPairs,
		revocationCache: revocationCache,
		// tokenPrefix defaults to "" — prefixing is opt-in via WithTokenPrefix.
	}, nil
}

// WithTokenPrefix sets this host's white-label API token prefix. Prefixing is
// off by default (empty), in which case tokens are emitted as bare
// "v4.public." PASETO strings. When set, the prefix REPLACES the PASETO header
// on the wire (see wrap/unwrap). Returns the receiver for chaining. This is the
// single configuration point for the prefix; the controller sources it from
// KDexHost.spec.auth.apiToken.tokenPrefix (falling back to the
// NexusConfiguration default) and calls this once per host.
func (tm *TokenManager) WithTokenPrefix(prefix string) *TokenManager {
	tm.tokenPrefix = prefix
	return tm
}

// TokenPrefix returns this host's white-label API token prefix (empty when
// prefixing is off). Callers that need to discriminate a brand-prefixed PAT on
// the wire (e.g. the Bearer auth path) use this to recognize the prefix without
// reaching into the manager's internals.
func (tm *TokenManager) TokenPrefix() string {
	return tm.tokenPrefix
}

// WithMaxTTL sets the longest lifetime this host mints an API token for; zero
// (the default) leaves mint lifetimes unbounded. The controller sources it from
// KDexHost.spec.auth.apiToken.maxTTL. Returns the receiver for chaining.
func (tm *TokenManager) WithMaxTTL(maxTTL time.Duration) *TokenManager {
	tm.maxTTL = maxTTL
	return tm
}

// MaxTTL returns the host's maximum API token lifetime, zero when unbounded.
func (tm *TokenManager) MaxTTL() time.Duration {
	return tm.maxTTL
}

// MaxRevocationLifetime bounds every revocation's lifetime, whatever a
// caller asks for (a ttl override), a revoked token carries (its exp) or the
// host's maxTTL is. The counter pair stores its expiry in Unix nanoseconds,
// which wrap past the year 2262: an unbounded lifetime would give a pair
// that is pruned at once and never counts against RevocationCap (#261). 100
// years leaves well over a century of headroom.
const MaxRevocationLifetime = 100 * 365 * 24 * time.Hour

// RevocationTTL is the shortest lifetime of a revocation: never shorter than
// the longest token this host can mint, so a revoked token cannot come back,
// up to MaxRevocationLifetime.
func (tm *TokenManager) RevocationTTL() time.Duration {
	horizon := RevocationHorizon
	if tm.revocationHorizon > 0 {
		horizon = tm.revocationHorizon
	}
	return min(max(horizon, tm.maxTTL), MaxRevocationLifetime)
}

// revocationLifetime is how long a revocation asked to last ttl lasts:
// raised to RevocationTTL, so no caller shortens one, and bounded by
// MaxRevocationLifetime, so no caller overflows one.
func (tm *TokenManager) revocationLifetime(ttl time.Duration) time.Duration {
	return min(max(ttl, tm.RevocationTTL()), MaxRevocationLifetime)
}

// revoke records that every token carrying jti and issued up to now plus
// revocationSkewMargin is revoked, for at least RevocationTTL, in the
// revocation store. The margin goes into the one now that both the counter
// pair and the entry take, so compaction compares like with like (#250). It
// counts the revocation in sub's set first (countRevocation), so a crash
// between the two writes overcounts rather than leaves an entry nobody
// counted, and a revocation refused at RevocationCap writes nothing.
func (tm *TokenManager) revoke(ctx context.Context, sub, jti string, ttl time.Duration, opts []RevokeOption) error {
	var o revokeOptions
	for _, opt := range opts {
		opt(&o)
	}
	now := tm.clock().UTC().Add(revocationSkewMargin)
	// Bounded before any UnixNano use (newRevocationPair).
	ttl = tm.revocationLifetime(ttl)
	if err := tm.countRevocation(ctx, sub, jti, now, now.Add(ttl), o); err != nil {
		return err
	}
	// The entry outlives every token it revokes: one minted inside the
	// margin expires up to ttl after now, which is the margin past the
	// clock, so the entry's lifetime takes the margin too and ends with
	// its counter pair's.
	return tm.recordRevocation(ctx, tm.revocationCache, jti, now, ttl+revocationSkewMargin)
}

// recordRevocation stores now as key's revocation time in store, atomically
// against concurrent revocations. A shorter ttl than RevocationTTL is raised,
// so no caller can shorten a revocation by re-revoking with a small one, and
// a longer one than MaxRevocationLifetime (plus the skew margin a per-key
// entry takes, see revoke) is bounded.
//
// The stored time never moves backwards: a re-revocation on a replica whose
// clock lags keeps the later time, or the tokens issued in between would
// validate again. Replicas are assumed NTP-synced; a per-key revocation
// stores its time plus revocationSkewMargin (revoke), so a token minted on a
// replica up to that far ahead is still revoked (kdex-tech/host-manager#250).
func (tm *TokenManager) recordRevocation(ctx context.Context, store cache.Cache, key string, now time.Time, ttl time.Duration) error {
	_, err := tm.recordRevocationAt(ctx, store, key, now, ttl)
	return err
}

// recordRevocationAt is recordRevocation that also returns the time the
// entry holds afterwards: now, or the later time it kept.
func (tm *TokenManager) recordRevocationAt(ctx context.Context, store cache.Cache, key string, now time.Time, ttl time.Duration) (time.Time, error) {
	var held time.Time
	_, err := store.Update(ctx, key, func(stored string, found bool) (string, bool) {
		// An entry with no readable time revoked outright; now revokes
		// every token that exists, so it replaces it and lets the key be
		// re-minted afterwards.
		if at, perr := time.Parse(time.RFC3339Nano, stored); found && perr == nil && at.After(now) {
			held = at
			return stored, true // refresh the ttl, keep the later time
		}
		held = now
		return now.Format(time.RFC3339Nano), true
	}, cache.WithTTL(min(max(ttl, tm.RevocationTTL()), MaxRevocationLifetime+revocationSkewMargin)))
	return held, err
}

// CapTTL shortens ttl to the host's maximum. It is for lifetimes the server
// chooses itself; a lifetime a caller asked for is refused, not shortened, so
// the caller is never handed a token that expires sooner than it requested.
func (tm *TokenManager) CapTTL(ttl time.Duration) time.Duration {
	if tm.maxTTL > 0 && ttl > tm.maxTTL {
		return tm.maxTTL
	}
	return ttl
}

// wrap converts a freshly signed token to its on-the-wire form by REPLACING the
// PASETO "v4.public." header with this host's brand prefix (e.g.
// "kdex_pat_<payload>.<footer>"). No-op when no prefix is configured. Must be
// applied only AFTER signing. Because the swap is a deterministic substitution
// of a fixed header for a fixed prefix, unwrap restores the exact original
// bytes, so the signature is unaffected.
func (tm *TokenManager) wrap(signed string) string {
	if tm.tokenPrefix == "" {
		return signed
	}
	return tm.tokenPrefix + strings.TrimPrefix(signed, pasetoV4PublicHeader)
}

// unwrap restores the PASETO header on an inbound token before parsing. It is
// deliberately lenient and ordered so bare tokens are detected first: a token
// that already begins with "v4.public." (e.g. issued before prefixing was
// enabled, or sent by a client that omits the prefix) is returned unchanged;
// otherwise, if it carries this host's prefix, the prefix is swapped back to
// the header. Anything else is passed through untouched (it will fail the
// signature check downstream). Must be applied BEFORE any parse.
func (tm *TokenManager) unwrap(signed string) string {
	if tm.tokenPrefix == "" || strings.HasPrefix(signed, pasetoV4PublicHeader) {
		return signed
	}
	if rest, ok := strings.CutPrefix(signed, tm.tokenPrefix); ok {
		return pasetoV4PublicHeader + rest
	}
	return signed
}

func (tm *TokenManager) KeyPairs() KeyPairs {
	return tm.keyPairs
}

// RevokeByMetadata revokes the key (aud, sub, act) as of now. It is counted
// in sub's revocation set and refused with ErrRevocationLimit for a new key
// past RevocationCap, unless opts holds RevokeAny.
func (tm *TokenManager) RevokeByMetadata(ctx context.Context, aud, sub, act string, ttl time.Duration, opts ...RevokeOption) error {
	if tm.revocationCache == nil {
		return fmt.Errorf("revocation cache not configured")
	}

	return tm.revoke(ctx, sub, GenerateJTI(aud, sub, act), ttl, opts)
}

// RevokeSubject revokes, as of now, every API token this host issued for
// sub on any audience, whatever its act, so it reaches keys nobody recorded.
// SubjectRevokedSince lets the paths that issue new credentials refuse one
// whose authentication predates it. A token minted afterwards from a fresh
// authentication (a re-signup under the same address, or a re-login,
// including a silent one through an upstream IdP, whose session this does
// not end) is valid. Like a
// per-token revocation it lasts at least RevocationTTL and never moves back.
// It is not counted against RevocationCap, and it compacts the per-key
// revocations of sub it supersedes (compactRevocations), which resets the
// count; a per-key entry still inside its skew margin is stored after it and
// survives until a later revoke-all. Unlike a per-key revocation it stores
// now with no skew margin, or a re-login right after it would read as a
// revoked session (#250). It answers once the subject-wide key is written;
// the compaction runs after, in the background (compactInBackground), so a
// failed one is logged, not returned. See kdex-tech/host-manager#257, #261.
func (tm *TokenManager) RevokeSubject(ctx context.Context, sub string, ttl time.Duration) error {
	if tm.revocationCache == nil {
		return fmt.Errorf("revocation cache not configured")
	}

	cutoff, err := tm.recordRevocationAt(ctx, tm.revocationCache, subjectRevocationKey(sub), tm.clock().UTC(), ttl)
	if err != nil {
		return err
	}
	tm.compactInBackground(ctx, sub, cutoff)
	return nil
}

// compactionTimeout bounds a compaction's entry phase: the counter read and
// the per-key entry Updates (compactRevocations).
const compactionTimeout = 30 * time.Second

// counterRewriteTimeout bounds a compaction's final counter rewrite. It is
// its own deadline, so the rewrite still runs when the entry phase used up
// compactionTimeout.
const counterRewriteTimeout = 5 * time.Second

// maxConcurrentCompactions bounds the subjects one TokenManager compacts at
// a time.
const maxConcurrentCompactions = 4

// pendingCompaction is a subject's compaction in flight. A revoke-all that
// arrives while it runs sets rerun and raises cutoff to its own.
type pendingCompaction struct {
	cutoff time.Time
	rerun  bool
}

// compactInBackground runs compactRevocations for a revoke-all after the
// revoke-all has answered: it costs a store transaction per per-key entry
// (up to revocationSetMax), which the caller should not wait on, and a
// client that hangs up must not abort it halfway. It runs on a context
// detached from ctx (keeping its values, so its logger), tracked by
// tm.compactions (WaitForCompactions).
//
// At most one compaction of a subject is in flight per TokenManager. A
// revoke-all that arrives while one runs marks it to run once more, with the
// newest cutoff, when it ends; a burst of revoke-alls never stacks runs. At
// most maxConcurrentCompactions subjects compact at a time; a subject past
// the bound waits its turn in its goroutine, never in the request.
//
// A failure, and a panic, is logged and not retried: the subject-wide
// revocation is recorded either way; what is left uncompacted stays counted
// until it expires or a later revoke-all compacts it. See
// kdex-tech/host-manager#261.
func (tm *TokenManager) compactInBackground(ctx context.Context, sub string, cutoff time.Time) {
	ctx = context.WithoutCancel(ctx)

	tm.compactMu.Lock()
	if p, ok := tm.compacting[sub]; ok {
		p.rerun = true
		if cutoff.After(p.cutoff) {
			p.cutoff = cutoff
		}
		tm.compactMu.Unlock()
		return
	}
	if tm.compacting == nil {
		tm.compacting = make(map[string]*pendingCompaction)
		tm.compactSlots = make(chan struct{}, maxConcurrentCompactions)
	}
	p := &pendingCompaction{cutoff: cutoff}
	tm.compacting[sub] = p
	slots := tm.compactSlots
	tm.compactMu.Unlock()

	tm.compactions.Go(func() {
		defer func() {
			if r := recover(); r != nil {
				logf.FromContext(ctx).Error(fmt.Errorf("panic: %v", r), "the revocation compaction panicked",
					"stack", string(debug.Stack()))
			}
			// The subject is free for the next revoke-all, even after a
			// panic.
			tm.compactMu.Lock()
			if tm.compacting[sub] == p {
				delete(tm.compacting, sub)
			}
			tm.compactMu.Unlock()
		}()
		slots <- struct{}{}
		defer func() { <-slots }()
		for {
			tm.compactOnce(ctx, sub, cutoff)
			tm.compactMu.Lock()
			if !p.rerun {
				delete(tm.compacting, sub)
				tm.compactMu.Unlock()
				return
			}
			p.rerun, cutoff = false, p.cutoff
			tm.compactMu.Unlock()
		}
	})
}

// compactOnce is one compaction run of compactInBackground. A failure is
// logged; a panic is recovered and logged with its stack, so compaction
// never ends the process.
func (tm *TokenManager) compactOnce(ctx context.Context, sub string, cutoff time.Time) {
	log := logf.FromContext(ctx)
	defer func() {
		if r := recover(); r != nil {
			log.Error(fmt.Errorf("panic: %v", r), "the revocation compaction panicked",
				"stack", string(debug.Stack()))
		}
	}()
	if tm.compactionRun != nil {
		defer tm.compactionRun(sub, cutoff)()
	}
	if err := tm.compactRevocations(ctx, sub, cutoff); err != nil {
		log.Error(err, "the subject is revoked, but its per-key revocations were not compacted")
	}
}

// SubjectRevokedSince reports whether sub was revoked (RevokeSubject) at or
// after issuedAt, i.e. whether a credential for sub authenticated at issuedAt
// is cut off. A store that cannot be read is an error, never a no.
func (tm *TokenManager) SubjectRevokedSince(ctx context.Context, sub string, issuedAt time.Time) (bool, error) {
	if tm.revocationCache == nil {
		return false, nil
	}
	revokedAt, found, _, err := tm.revocationCache.Get(ctx, subjectRevocationKey(sub))
	if err != nil {
		return false, fmt.Errorf("failed to check revocation status: %w", err)
	}
	return found && revokedNoEarlierThan(revokedAt, issuedAt), nil
}

// subjectRevocationKey is the revocation-store key of sub. The store is
// already per host (its cache prefix), so a subject revocation covers every
// audience this host issues tokens for.
func subjectRevocationKey(sub string) string {
	hash := sha256.Sum256([]byte(sub))
	return subjectRevocationPrefix + hex.EncodeToString(hash[:])
}

// RevokeToken revokes signed's key as of now. Like RevokeByMetadata it is
// counted in the token's subject's set and capped unless opts holds
// RevokeAny; an expired token is not revoked, so not counted.
func (tm *TokenManager) RevokeToken(ctx context.Context, signed string, opts ...RevokeOption) error {
	if tm.revocationCache == nil {
		return fmt.Errorf("revocation cache not configured")
	}

	// Strip the application-level prefix (if any) before any PASETO parsing.
	signed = tm.unwrap(signed)

	// 1. Peek at the footer to get the KID
	parser := paseto.NewParser()
	footerBytes, err := parser.UnsafeParseFooter(paseto.V4Public, signed)
	if err != nil {
		return err
	}

	var footerData struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(footerBytes, &footerData); err != nil {
		return err
	}

	// 2. Lookup the public key
	keyPair, exists := tm.keyPairs.GetKey(footerData.KID)
	if !exists {
		return fmt.Errorf("key not found: %s", footerData.KID)
	}

	// 3. Parse the token to get JTI and expiration
	// We don't use tm.ValidateToken because it might perform a revocation check
	// and we want to be able to revoke a token even if it's already revoked (idempotency).
	token, err := parser.ParseV4Public(*keyPair.PublicKey, signed, nil)
	if err != nil {
		return err
	}

	jti, err := token.GetJti()
	if err != nil {
		return err
	}

	sub, err := token.GetSubject()
	if err != nil {
		return err
	}

	exp, err := token.GetExpiration()
	if err != nil {
		return err
	}

	ttl := time.Until(exp)
	if ttl <= 0 {
		// Already expired, no need to revoke in cache
		return nil
	}

	return tm.revoke(ctx, sub, jti, ttl, opts)
}

// revoked reports whether a revocation covers token: one of its jti or one of
// its subject, in the revocation store. The lookups run concurrently, which
// valkey-go pipelines into about one round trip. A store that cannot be read
// fails the check rather than admitting the token.
func (tm *TokenManager) revoked(ctx context.Context, token *paseto.Token) (bool, error) {
	jti, err := token.GetJti()
	if err != nil {
		return false, err
	}
	sub, err := token.GetSubject()
	if err != nil {
		return false, err
	}

	keys := []string{jti, subjectRevocationKey(sub)}

	revoked := make([]bool, len(keys))
	errs := make([]error, len(keys))
	var wg sync.WaitGroup
	for i, key := range keys {
		wg.Go(func() {
			revokedAt, found, _, err := tm.revocationCache.Get(ctx, key)
			revoked[i], errs[i] = found && issuedNoLaterThan(token, revokedAt), err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return false, fmt.Errorf("failed to check revocation status: %w", err)
	}
	return slices.Contains(revoked, true), nil
}

// issuedNoLaterThan reports whether token was issued at or before a revocation stored
// at revokedAt. An entry without a timestamp (written before revocations
// carried one) or a token without an iat revokes outright.
func issuedNoLaterThan(token *paseto.Token, revokedAt string) bool {
	iat, err := token.GetIssuedAt()
	if err != nil {
		return true
	}
	return revokedNoEarlierThan(revokedAt, iat)
}

// revokedNoEarlierThan reports whether a revocation stored at revokedAt
// covers something issued at issuedAt. An entry without a readable time
// revokes outright.
func revokedNoEarlierThan(revokedAt string, issuedAt time.Time) bool {
	at, err := time.Parse(time.RFC3339Nano, revokedAt)
	if err != nil {
		return true
	}
	return !issuedAt.After(at)
}

// MintStatelessKey mints a PASETO API token for sub, recording kind, the kind
// of sub, in sign.ClaimSubjectKind. The PAT's roles are resolved with that
// kind for its whole life, so a kind this release does not know (or none) is
// refused with ErrUnknownSubjectKind rather than recorded. It takes no
// context and has no production caller; the store reads of its mint run on
// context.Background().
func (tm *TokenManager) MintStatelessKey(aud, sub string, kind kdexv1alpha1.SubjectKind, action, scope string, ttl time.Duration) (string, error) {
	signed, _, err := tm.mintKey(context.Background(), aud, sub, kind, action, scope, "", ttl)
	return signed, err
}

// MintStatelessKeyExpiring is MintStatelessKey that also returns the expiry
// the token carries, for a caller that reports it (the mint's audit line,
// #334) instead of recomputing it from the clock. It is the zero time when
// no token is minted. The mint's store reads run on ctx.
func (tm *TokenManager) MintStatelessKeyExpiring(ctx context.Context, aud, sub string, kind kdexv1alpha1.SubjectKind, action, scope string, ttl time.Duration) (string, time.Time, error) {
	return tm.mintKey(ctx, aud, sub, kind, action, scope, "", ttl)
}

// MintClientKey is MintStatelessKey for a PAT issued to an OAuth client: it
// also records clientID in sign.ClaimClientID, so the FAT minted for the PAT
// names that client rather than the key (#295). Only the token endpoint's
// resource-PAT mint calls it, with the client the grant authenticated; no
// caller-facing mint surface takes a client, so a caller cannot choose one.
// The client is not part of the jti, so revocation keys do not change with it.
// The mint's store reads run on ctx.
func (tm *TokenManager) MintClientKey(ctx context.Context, aud, sub string, kind kdexv1alpha1.SubjectKind, action, scope, clientID string, ttl time.Duration) (string, error) {
	if clientID == "" {
		return "", fmt.Errorf("refusing to mint a client API token for no client")
	}
	signed, _, err := tm.mintKey(ctx, aud, sub, kind, action, scope, clientID, ttl)
	return signed, err
}

// mintKey mints a PASETO API token, recording clientID when it is non-empty,
// and returns it with the expiry it carries (whole seconds, as the token
// records it). Its revocation-store reads run on ctx.
func (tm *TokenManager) mintKey(ctx context.Context, aud, sub string, kind kdexv1alpha1.SubjectKind, action, scope, clientID string, ttl time.Duration) (string, time.Time, error) {
	// FAIL CLOSED, the PASETO half of the JWT rule in sign.Signer. A PAT is a
	// credential; a credential that names nobody is not a supported
	// configuration. paseto.Token.SetSubject would happily write `sub: ""`,
	// and unlike a MISSING claim (which Token.GetSubject rejects at parse) an
	// EMPTY one survives every rule the parser applies -- so without this the
	// only PASETO shape that can carry an unattributable identity is the one
	// we would have minted ourselves. See sign.ErrSubjectlessCredential.
	if sub == "" {
		apitokenLog.Error(sign.ErrSubjectlessCredential,
			"refusing to mint an API token for a credential that names nobody; "+sign.SubjectlessRemedy,
			"audience", aud, "action", action)
		return "", time.Time{}, sign.ErrSubjectlessCredential
	}

	if !kind.Known() {
		apitokenLog.Error(ErrUnknownSubjectKind, "refusing to mint an API token without a known subject kind",
			"audience", aud, "action", action, "kind", string(kind))
		return "", time.Time{}, fmt.Errorf("%w: %q", ErrUnknownSubjectKind, kind)
	}

	// Every mint path signs here, so the host's maximum holds whichever one
	// computed ttl (host-manager#238).
	if tm.maxTTL > 0 && ttl > tm.maxTTL {
		return "", time.Time{}, fmt.Errorf("%w: requested %s, maximum %s", ErrTTLExceedsMax, ttl, tm.maxTTL)
	}

	// Every mint path signs here, so the revocation cap (#261) and the
	// per-key revocation's skew margin (#250) hold whichever one mints, the
	// resource-PAT mint included.
	now := tm.clock()
	jti := GenerateJTI(aud, sub, action)
	if err := tm.refuseMint(ctx, sub, jti, now); err != nil {
		return "", time.Time{}, err
	}

	exp := now.Add(ttl)

	token := paseto.NewToken()

	token.SetAudience(aud)
	token.SetExpiration(exp)
	// iat carries sub-second precision (RFC 3339 allows it; go-paseto's
	// GetTime parses it) where SetIssuedAt would truncate to whole seconds:
	// a revocation revokes the tokens issued up to it, so a key re-minted in
	// the same second as a revocation must be distinguishable from one
	// minted before it.
	//
	// DEPENDENCY workaround. Pinned: aidanwoods.dev/go-paseto v1.6.0, which
	// is also the newest release (checked 2026-10-22: v1.6.0 of
	// 2025-12-27 is @latest, and upstream main at 8653d50 is that tag).
	// Token.SetTime there still formats with time.RFC3339, i.e. whole
	// seconds, so no upgrade fixes this. It is a library choice rather than
	// a defect (its GetTime parses fractional seconds), so the workaround
	// stands: once a release's SetTime keeps sub-second precision, replace
	// this line with token.SetIssuedAt(now).
	token.SetString("iat", now.UTC().Format(time.RFC3339Nano))
	token.SetIssuer(tm.issuer)
	token.SetJti(jti)
	token.SetNotBefore(now)
	token.SetSubject(sub)

	token.SetString("act", action)
	token.SetString("scp", scope)
	// Not part of the jti, so revocation keys do not change with it.
	token.SetString(sign.ClaimSubjectKind, string(kind))
	if clientID != "" {
		token.SetString(sign.ClaimClientID, clientID)
	}

	token.SetFooter([]byte(`{"kid":"` + tm.activeKey.KeyId + `"}`))

	signed := token.V4Sign(*tm.activeKey.SecretKey, nil)

	// The exp the token records, which SetExpiration writes in whole
	// seconds.
	return tm.wrap(signed), exp.Truncate(time.Second), nil
}

// ValidateToken parses and verifies a PASETO API token.
//
// expectedAudience is REQUIRED in spirit but technically optional in
// signature:
//   - non-empty: a paseto.ForAudience rule is added so a token minted
//     for a different audience is rejected. This is the correct mode
//     for any handler that uses ValidateToken's success as proof the
//     bearer should be granted access on the receiving party.
//   - empty: the audience check is skipped. This is ONLY appropriate
//     when the token is being INSPECTED (e.g. to extract its subject
//     for a revocation flow) — not when validating for use. Passing
//     "" in any other context is the kdex-tech/host-manager#69
//     confused-deputy regression.
func (tm *TokenManager) ValidateToken(ctx context.Context, signed, expectedAudience string) (*TokenData, error) {
	var audienceRule paseto.Rule
	if expectedAudience != "" {
		audienceRule = paseto.ForAudience(expectedAudience)
	}
	return tm.validate(ctx, signed, audienceRule, expectedAudience)
}

// ValidateTokenForAudiences is ValidateToken for a token that may carry any
// one of audiences: it passes when the token's `aud` equals some entry, with
// a single parse and signature verify, where trying each audience in turn
// with ValidateToken verifies the signature once per audience tried.
//
// It never skips the audience check: empty entries are ignored, and a list
// with no non-empty entry is an error, so this cannot fall into
// ValidateToken's inspect-only "" mode (#69).
func (tm *TokenManager) ValidateTokenForAudiences(ctx context.Context, signed string, audiences []string) (*TokenData, error) {
	auds := make([]string, 0, len(audiences))
	for _, a := range audiences {
		if a != "" {
			auds = append(auds, a)
		}
	}
	if len(auds) == 0 {
		return nil, errors.New("no audience to validate the api token against")
	}
	return tm.validate(ctx, signed, forAnyAudience(auds), strings.Join(auds, " "))
}

// forAnyAudience is paseto.ForAudience for a set: it passes when the token's
// `aud` equals any of audiences, compared in constant time as ForAudience
// compares.
func forAnyAudience(audiences []string) paseto.Rule {
	return func(token paseto.Token) error {
		tAud, err := token.GetAudience()
		if err != nil {
			return err
		}
		for _, a := range audiences {
			if subtle.ConstantTimeCompare([]byte(tAud), []byte(a)) == 1 {
				return nil
			}
		}
		return fmt.Errorf("this token is not intended for any of %q. `%s' found", audiences, tAud)
	}
}

// validate is ValidateToken's pipeline with the audience rule given
// (nil: none). expected names the expected audience(s) in a log line.
func (tm *TokenManager) validate(ctx context.Context, signed string, audienceRule paseto.Rule, expected string) (*TokenData, error) {
	// Strip the application-level prefix (if any) before any PASETO parsing.
	signed = tm.unwrap(signed)

	// 1. Peek at the footer without verifying the signature
	// This is safe because the footer is always in the clear (Base64)
	parser := paseto.NewParser()
	footerBytes, err := parser.UnsafeParseFooter(paseto.V4Public, signed)
	if err != nil {
		return nil, err
	}

	// 2. Extract the KID from the JSON footer
	var footerData struct {
		KID string `json:"kid"`
	}
	if err := json.Unmarshal(footerBytes, &footerData); err != nil {
		return nil, err
	}

	// 3. Lookup the public key in your local cache
	keyPair, exists := tm.keyPairs.GetKey(footerData.KID)
	if !exists {
		return nil, fmt.Errorf("key not found: %s", footerData.KID)
	}

	parser.AddRule(paseto.IssuedBy(tm.issuer))
	parser.AddRule(paseto.NotExpired())
	parser.AddRule(paseto.ValidAt(tm.clock()))
	if audienceRule != nil {
		parser.AddRule(audienceRule)
	}

	token, err := parser.ParseV4Public(*keyPair.PublicKey, signed, nil)
	if err != nil {
		return nil, err
	}

	// 4. Revocation check
	if tm.revocationCache != nil {
		revoked, err := tm.revoked(ctx, token)
		if err != nil {
			return nil, err
		}
		if revoked {
			return nil, fmt.Errorf("token revoked")
		}
	}

	subject, err := token.GetSubject()
	if err != nil {
		return nil, err
	}
	// FAIL CLOSED at the validation end too, symmetric with the mint above and
	// with the JWT check in Config.WithAuthentication. GetSubject already
	// rejects a MISSING `sub`; this rejects a PRESENT-but-empty one, which is
	// what a token minted before the mint-side guard existed carries. Every
	// caller of ValidateToken turns its success into an identity
	// (hostPATIdentity, the proxy's PAT bridge) or into an answer ABOUT an
	// identity (/-/apitokens/verify), so a token that names nobody has to be
	// invalid here rather than anonymous later.
	if subject == "" {
		logf.FromContext(ctx).Error(sign.ErrSubjectlessCredential,
			"rejecting an API token that names nobody; "+sign.SubjectlessRemedy,
			"audience", expected)
		return nil, sign.ErrSubjectlessCredential
	}

	action, err := token.GetString("act")
	if err != nil {
		return nil, err
	}

	scope, err := token.GetString("scp")
	if err != nil {
		return nil, err
	}

	audience, err := token.GetAudience()
	if err != nil {
		return nil, err
	}

	exp, err := token.GetExpiration()
	if err != nil {
		return nil, err
	}

	iat, err := token.GetIssuedAt()
	if err != nil {
		return nil, err
	}

	issuer, err := token.GetIssuer()
	if err != nil {
		return nil, err
	}

	jti, err := token.GetJti()
	if err != nil {
		return nil, err
	}

	nbf, err := token.GetNotBefore()
	if err != nil {
		return nil, err
	}

	// LEGACY(#268): a PAT minted before PATs recorded their kind has no knd,
	// and decodes with SubjectKind "" for the caller to classify. Once #268's
	// condition is met, a missing knd is refused like any missing claim. A
	// present knd that is not a string (null included) is malformed, and
	// refused now.
	//
	// Every live PAT is kind-less on the day this ships, so the absent case
	// must be as cheap as the present one (optionalStringClaim).
	kind, _, err := optionalStringClaim(token, sign.ClaimSubjectKind)
	if err != nil {
		return nil, err
	}

	// The client a resource PAT was issued to (MintClientKey), absent from
	// every other PAT. A present one that is not a non-empty string is
	// malformed, and refused like a malformed knd (#295).
	clientID, present, err := optionalStringClaim(token, sign.ClaimClientID)
	if err != nil {
		return nil, err
	}
	if present && clientID == "" {
		return nil, fmt.Errorf("api token claim %s is empty", sign.ClaimClientID)
	}

	return &TokenData{
		Audience:    audience,
		Expiration:  exp.Unix(),
		IssuedAt:    iat.Unix(),
		Issuer:      issuer,
		JTI:         jti,
		KID:         footerData.KID,
		NotBefore:   nbf.Unix(),
		Subject:     subject,
		Action:      action,
		Scope:       scope,
		SubjectKind: kdexv1alpha1.SubjectKind(kind),
		ClientID:    clientID,
	}, nil
}

// optionalStringClaim reads a claim that may be absent ("", false, nil)
// but, when present, must be a string: null or any other JSON type is
// malformed and refused. Token.Get into a json.RawMessage is the presence
// check: it fails only when the claim is absent (every stored claim is valid
// JSON), and copies just that claim's bytes, never decoding any other.
// go-paseto has no dedicated presence check; it is pinned at v1.6.0, its
// latest release, and this needs none.
func optionalStringClaim(token *paseto.Token, name string) (value string, present bool, err error) {
	var raw json.RawMessage
	if token.Get(name, &raw) != nil {
		return "", false, nil
	}
	if string(raw) == "null" {
		return "", true, fmt.Errorf("api token claim %s is null", name)
	}
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", true, fmt.Errorf("api token claim %s is not a string: %w", name, err)
	}
	return value, true, nil
}

// GenerateJTI is a key's revocation key, sha256("aud:sub:act") in hex. The
// encoding is not escaped, so it names one (aud, sub, act) only because the
// API token endpoints bound what reaches it: act excludes ':' and aud is one
// the host issues (host.checkTokenMetadataLocked, on mint and on the
// self-service metadata revoke). kdex-tech/host-manager#260 is closed by
// that check, not by a change to this encoding, so a jti every live token
// carries stays valid. An old token whose act holds ':' is revocable by the
// token form only. Two allowlisted auds that differ by a ':' suffix (routing
// domains h and h:8443) can still collide; that residual is documented in
// the README.
func GenerateJTI(aud, sub, act string) string {
	hash := sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%s", aud, sub, act)))

	return hex.EncodeToString(hash[:])
}

func GenerateKID(pubBytes []byte) string {
	hash := sha256.Sum256(pubBytes)

	return hex.EncodeToString(hash[:])[:16]
}

func GenerateDevmodeKeyPair() *KeyPairs {
	once.Do(func() {
		secretKey := paseto.NewV4AsymmetricSecretKey()

		publicKey := secretKey.Public()
		exportedBytes := publicKey.ExportBytes()

		instance = &KeyPairs{
			{
				ActiveKey: true,
				KeyId:     GenerateKID(exportedBytes),
				PublicKey: &publicKey,
				SecretKey: &secretKey,
			},
		}
	})
	return instance
}

// LoadKeysFromSecret loads an key pair from a Kubernetes Secret.
func LoadKeysFromSecret(secret *corev1.Secret, isActive bool) (*KeyPair, error) {
	privateKeyBytes, ok := secret.Data["private-key"]
	if !ok || len(privateKeyBytes) == 0 {
		return nil, fmt.Errorf("private-key is required")
	}

	secretKey, err := paseto.NewV4AsymmetricSecretKeyFromBytes(privateKeyBytes)
	if err != nil {
		return nil, err
	}

	publicKey := secretKey.Public()
	exportedBytes := publicKey.ExportBytes()
	publicKeyBytes, ok := secret.Data["public-key"]

	if ok {
		if !bytes.Equal(exportedBytes, publicKeyBytes) {
			return nil, fmt.Errorf("public key %x does not match argument %x", exportedBytes, publicKeyBytes)
		}
	}

	keyPair := &KeyPair{
		KeyId:     GenerateKID(exportedBytes),
		PublicKey: &publicKey,
		SecretKey: &secretKey,
	}

	keyPair.ActiveKey = isActive

	return keyPair, nil
}
