package auth

import (
	"crypto/rand"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/auth/dcr"
	"github.com/kdex-tech/host-manager/internal/auth/idtoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/kdex-tech/host-manager/internal/utils"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// OAuthCallbackPath is the path this host serves the OIDC authorization-code
// callback on, and the path component of the redirect_uri sent to the provider.
//
// It is one constant rather than two literals deliberately: the value is
// registered by hand with the identity provider, which compares it exactly, so
// a drift between the path we advertise and the path we serve would present as
// an authorization failure with no local symptom to trace it by. The handler
// registration in internal/host reads this same constant.
const OAuthCallbackPath = "/-/oauth/callback"

// OAuthAuthorizePath and OAuthConsentPath are served by internal/host and
// referenced from internal/auth (the consent redirect, the consent form).
const (
	OAuthAuthorizePath = "/-/oauth/authorize"
	OAuthConsentPath   = "/-/oauth/consent"
)

// DCRConfig is the resolved per-host Dynamic Client Registration config.
type DCRConfig struct {
	Enabled                bool
	ClientTTL              time.Duration
	MaxClients             int32
	AllowedRedirectSchemes []string
}

type AuthClient struct {
	AllowedGrantTypes []string
	AllowedScopes     []string
	AllowedResources  []string
	ClientID          string
	ClientSecret      string
	Description       string
	Name              string
	Public            bool
	RedirectURIs      []string
	// Source is the Secret that supplied this client (namespace/name), for a
	// statically configured client; empty for one from the DCR store. It is
	// carried so a failed client authentication can log WHICH object was
	// checked — the diagnostic that tells "the caller sent a stale secret"
	// apart from "another Secret owns this id" — and it never holds a value
	// from the Secret. See kdex-tech/host-manager#297.
	Source string
	// RequireConsent is set only for dynamically registered clients: they are
	// registered anonymously, so a code is issued to them only after the
	// user allows the client at that redirect (/-/oauth/consent).
	RequireConsent bool
	RequirePKCE    bool
}

type Config struct {
	ActivePair            *keys.KeyPair
	AnonymousEntitlements []string
	Audience              string
	AutoExtendSession     bool
	Clients               map[string]AuthClient
	CookieName            string
	FunctionURLs          []string
	Issuer                string
	KeyPairs              *keys.KeyPairs
	MaxSessionAge         time.Duration
	OIDC                  struct {
		BlockKey             string
		ClientID             string
		ClientSecret         string
		IDTokenStore         idtoken.IDTokenStore
		Name                 string
		ProviderURL          string
		RedirectURL          string
		Scopes               []string
		RoleBindingClaim     string
		RequireEmailVerified bool
	}
	DCR      DCRConfig
	DCRStore *dcr.Store
	// DCRConsent remembers which dynamically registered clients each user
	// allowed. nil when DCR is off; callers treat nil as "never consented".
	DCRConsent *dcr.ConsentStore
	// OAuth2ResourceMetadata maps an oauth2-protected resource's basePath to
	// that resource's RFC 9728 metadata URL. It exists so the 401 this
	// middleware returns for an invalid bearer can carry the same
	// resource_metadata challenge the proxy's oauth2 gate emits for an
	// anonymous caller (#180) — the middleware wraps the whole mux and has no
	// other way to know which function a path belongs to.
	//
	// A read-only snapshot of internal/host.oauth2ProtectedResources(),
	// installed by SetHost whenever the host's functions change. Nil is fine:
	// the challenge then omits resource_metadata and is still RFC 6750
	// conformant.
	OAuth2ResourceMetadata    map[string]string
	MintCapCache              cache.Cache
	MintTokenEnabled          bool
	MintTokenTTLCap           time.Duration
	MintTokenCapabilityTTLCap time.Duration
	MintTokenUsesCap          int
	MintTokenDestructiveVerbs []string
	MintTokenURLDelivery      bool
	RefreshTokenTTL           time.Duration
	// RefreshGraceWindow keeps a rotated refresh token's RESULT replayable
	// for a short period so concurrent refreshes from one client do not
	// race (RFC 9700 4.14; kdex-tech/host-manager#169). Zero disables it,
	// restoring strict single-winner rotation.
	//
	// Deliberately NOT a KDexHost.spec.auth field: a CRD change would force
	// a paired nexus-manager release. Per-host override goes through
	// KDexHost.spec.helm.hostManager.values instead.
	RefreshGraceWindow time.Duration
	Signer             sign.Signer
	// ClaimMappings are the host's spec.auth.claimMappings rules. They shape
	// EVERY token the host issues: the session Signer above bakes them in, and
	// the per-function FAT signer (proxy.go) prepends them to its own
	// fn.Spec.ClaimMappings — so a rule authored once on the host applies
	// uniformly. See #138. Build sets it with setClaimMappings, which also
	// caches its targets (ClaimMappingTargets).
	ClaimMappings []dmapper.MappingRule
	// claimMappingTargets caches ClaimMappingTargets for ClaimMappings.
	claimMappingTargets map[string]struct{}
	// mappedBindingClaims caches bindingClaimsMapped, valid while
	// mappedBindingClaimsCached: Build sets both once ClaimMappings and the
	// OIDC binding rule are known, and setClaimMappings drops them.
	mappedBindingClaims       []string
	mappedBindingClaimsCached bool

	// ClaimMapper is ClaimMappings compiled once, retained so any reader of an
	// auth context can apply the SAME enrichment the session-token signer does.
	// Without it the only compiled host mapper lived inside Build's local scope
	// and was handed to the Signer alone, so a context assembled OUTSIDE the
	// mint path -- a host-audience PAT identity (#175) -- carried its
	// data-driven source claims unfolded, and every non-proxied reader
	// evaluated a smaller entitlement set than the proxy gate enforced.
	// See kdex-tech/host-manager#192.
	ClaimMapper  *dmapper.Mapper
	TokenManager *apitoken.TokenManager
	TokenTTL     time.Duration
}

// ClaimMappingTargets is the set of top-level claims the host's ClaimMappings
// write (sign.TargetClaim). A session token's value for one of these may be
// the host's output, not what the subject's authenticator asserted, so a
// mint that reads claims back from a minted token must not treat it as
// IdP-asserted (authCodeIdentityClaims). Computed once by Build (via
// setClaimMappings), since every auth-code redemption and refresh reads it;
// a Config assembled without either (a test literal) computes it per call.
// The returned map is shared: callers must not modify it. See
// kdex-tech/host-manager#311.
func (c *Config) ClaimMappingTargets() map[string]struct{} {
	if c.claimMappingTargets != nil {
		return c.claimMappingTargets
	}
	return claimMappingTargets(c.ClaimMappings)
}

// setClaimMappings installs rules as the host's ClaimMappings together with
// their target set, so the two never disagree.
func (c *Config) setClaimMappings(rules []dmapper.MappingRule) {
	c.ClaimMappings = rules
	c.claimMappingTargets = claimMappingTargets(rules)
	c.mappedBindingClaims, c.mappedBindingClaimsCached = nil, false
}

// bindingClaimsMapped returns the claims the role-binding key depends on
// that a host ClaimMappings rule writes, which authCodeIdentityClaims
// therefore never carries: the RoleBindingClaim itself, and email_verified
// when binding on a verified email. Empty when binding on `sub`. Computed
// once by Build (cacheMappedBindingClaims), since every host JWT's live
// resolve asks (jwtBindingSubject), as does every read of the binding key
// record (bindingKeyReadable) and every narrowed site's write
// (recordNarrowedBindingKey), all via Exchanger.mappedBindingClaims; a
// Config assembled without it (a test literal) computes it per call. The
// returned slice is shared: callers must not modify it.
func (c *Config) bindingClaimsMapped() []string {
	if c.mappedBindingClaimsCached {
		return c.mappedBindingClaims
	}
	return c.computeMappedBindingClaims()
}

func (c *Config) computeMappedBindingClaims() []string {
	mapped := c.ClaimMappingTargets()
	var hit []string
	for _, claim := range bindingKeyInputs(c.OIDC.RoleBindingClaim, c.OIDC.RequireEmailVerified) {
		if _, target := mapped[claim]; target {
			hit = append(hit, claim)
		}
	}
	return hit
}

// cacheMappedBindingClaims computes bindingClaimsMapped once, after
// ClaimMappings and the OIDC binding rule are set.
func (c *Config) cacheMappedBindingClaims() {
	c.mappedBindingClaims, c.mappedBindingClaimsCached = c.computeMappedBindingClaims(), true
}

func claimMappingTargets(rules []dmapper.MappingRule) map[string]struct{} {
	targets := make(map[string]struct{}, len(rules))
	for _, rule := range rules {
		targets[sign.TargetClaim(rule)] = struct{}{}
	}
	return targets
}

// EnrichAuthContext applies mapper (compiled ClaimMappings) to the auth context
// IN PLACE, so any enrichment a mapping performs (e.g. folding a backend-supplied
// source claim into entitlements) is reflected BEFORE the context is used to
// derive `held`, the identity gate, or a downstream token. It is the single
// authContext-enrichment primitive; callers MUST pass the SAME mapper the token
// or FAT signer uses for that context — host ClaimMappings for a session token,
// host + fn.Spec.ClaimMappings for a function's proxy path — so the enriched
// context and the token it yields never disagree. Idempotent for an
// already-enriched context (no raw source claims remain to re-fold);
// attenuation-safe (only ADDS mapped output, never removes a claim, and a
// downscoped capability token carries no source claims to re-expand); fail-safe
// (a mapping error leaves the context unchanged). ClaimMappings are the generic
// enrichment mechanism; the exceptions are the reserved claims
// (sign.ReservedClaims), which a mapping can neither change, add nor remove.
func EnrichAuthContext(ac AuthContext, mapper *dmapper.Mapper) {
	if mapper == nil || ac == nil {
		return
	}
	extra, err := mapper.Execute(map[string]any(ac))
	if err != nil {
		return
	}
	// A mapping never sets a reserved claim (sign.ReservedClaims): the
	// credential decided it, and the gate, the revocation cutoff and the FAT
	// all read it from here. That covers the mint-decided claims (auth_method
	// and the subject kind, which roles are resolved with) and the context's
	// own issue time, ClaimIssuedAt, which the subject-revocation cutoff
	// compares (CredentialPredatesRevocation, #257). The proxy runs the
	// function's rules here too, so without this a function author's rule
	// could rename the caller or widen the FAT's audience (#211).
	// A context whose live resolve failed is anonymous (#313): no rule
	// derives a grant for it from an identity claim either.
	sign.DropForbiddenMapped(ac, extra)
	maps.Copy(ac, extra)
}

type ConfigBuilder struct {
	APITokenManagerLoader  func() (*apitoken.TokenManager, error)
	Audience               string
	AuthClientLoader       func() (map[string]AuthClient, error)
	CacheManager           cache.CacheManager
	DevMode                bool
	Functions              kdexv1alpha1.KDexFunctionList
	Issuer                 string
	KeyLoader              func() (*keys.KeyPairs, error)
	OIDCClientConfigLoader func() (*OIDCClientConfig, error)
	RefreshGraceWindow     time.Duration
}

func NewConfigBuilder() *ConfigBuilder {
	return &ConfigBuilder{}
}

func (cb *ConfigBuilder) WithAuthClientLoader(authClientLoader func() (map[string]AuthClient, error)) *ConfigBuilder {
	cb.AuthClientLoader = authClientLoader
	return cb
}

func (cb *ConfigBuilder) WithKeyLoader(keyLoader func() (*keys.KeyPairs, error)) *ConfigBuilder {
	cb.KeyLoader = keyLoader
	return cb
}

func (cb *ConfigBuilder) WithOIDCClientConfigLoader(oidcClientConfigLoader func() (*OIDCClientConfig, error)) *ConfigBuilder {
	cb.OIDCClientConfigLoader = oidcClientConfigLoader
	return cb
}

func (cb *ConfigBuilder) WithAPITokenManagerLoader(apiTokenManagerLoader func() (*apitoken.TokenManager, error)) *ConfigBuilder {
	cb.APITokenManagerLoader = apiTokenManagerLoader
	return cb
}

func (cb *ConfigBuilder) WithAudience(audience string) *ConfigBuilder {
	cb.Audience = audience
	return cb
}

func (cb *ConfigBuilder) WithFunctions(functions kdexv1alpha1.KDexFunctionList) *ConfigBuilder {
	cb.Functions = functions
	return cb
}

func (cb *ConfigBuilder) WithIssuer(issuer string) *ConfigBuilder {
	cb.Issuer = issuer
	return cb
}

func (cb *ConfigBuilder) WithDevMode(devMode bool) *ConfigBuilder {
	cb.DevMode = devMode
	return cb
}

func (cb *ConfigBuilder) WithRefreshGraceWindow(d time.Duration) *ConfigBuilder {
	cb.RefreshGraceWindow = d
	return cb
}

func (cb *ConfigBuilder) WithCacheManager(cacheManager cache.CacheManager) *ConfigBuilder {
	cb.CacheManager = cacheManager
	return cb
}

func (cb *ConfigBuilder) Build(auth *kdexv1alpha1.Auth) (*Config, error) {
	cfg := &Config{}

	if auth != nil {
		if cb.KeyLoader != nil {
			keyPairs, err := cb.KeyLoader()
			if err != nil {
				return nil, err
			}
			cfg.KeyPairs = keyPairs
			cfg.ActivePair = keyPairs.ActiveKey()
		}

		if cfg.ActivePair == nil {
			return nil, fmt.Errorf("no key pairs found")
		}

		cfg.AnonymousEntitlements = auth.AnonymousEntitlements
		cfg.Audience = cb.Audience
		cfg.AutoExtendSession = auth.AutoExtendSession
		jwt := auth.GetJWT()
		cfg.CookieName = utils.IfElse(jwt.CookieName == "", "auth_token", jwt.CookieName)

		applyMintTokenPolicy(cfg, auth.MintToken)
		cb.buildMintCapCache(cfg)

		if len(cb.Functions.Items) > 0 {
			functionURLs := make([]string, 0, len(cb.Functions.Items))
			for _, fn := range cb.Functions.Items {
				if fn.Status.URL != "" {
					functionURLs = append(functionURLs, fn.Status.URL)
				}
			}
			cfg.FunctionURLs = functionURLs
		}

		cfg.Issuer = cb.Issuer

		maxSessionAgeString := utils.IfElse(auth.MaxSessionAge == "", "24h", auth.MaxSessionAge)
		maxSessionAge, err := time.ParseDuration(maxSessionAgeString)
		if err != nil {
			return nil, err
		}
		cfg.MaxSessionAge = maxSessionAge

		refreshTokenTTLString := utils.IfElse(auth.RefreshTokenTTL == "", "12h", auth.RefreshTokenTTL)
		refreshTokenTTL, err := time.ParseDuration(refreshTokenTTLString)
		if err != nil {
			return nil, err
		}
		cfg.RefreshTokenTTL = refreshTokenTTL
		cfg.RefreshGraceWindow = cb.RefreshGraceWindow

		jwtTTL := auth.GetJWT()
		tokenTTLString := utils.IfElse(jwtTTL.TokenTTL == "", "1h", jwtTTL.TokenTTL)
		tokenTTL, err := time.ParseDuration(tokenTTLString)
		if err != nil {
			return nil, err
		}
		cfg.TokenTTL = tokenTTL

		// Expose the host claimMappings so the per-function FAT signer can apply
		// them too (they otherwise only shape the session token). See #138.
		cfg.setClaimMappings(auth.ClaimMappings)

		var mapper *dmapper.Mapper
		if len(auth.ClaimMappings) > 0 {
			sign.WarnReservedTargets(auth.ClaimMappings, "source", "KDexHost spec.auth.claimMappings and its applied KDexHostExtensions")
			mapper, err = dmapper.NewMapper(auth.ClaimMappings)
			if err != nil {
				return nil, err
			}
		}
		// Retain it: readers outside the mint path need the same enrichment the
		// signer applies. See kdex-tech/host-manager#192.
		cfg.ClaimMapper = mapper
		signer, err := sign.NewSigner(
			cb.Audience,
			tokenTTL,
			cb.Issuer,
			&cfg.ActivePair.Private,
			cfg.ActivePair.KeyId,
			mapper,
		)
		if err != nil {
			return nil, err
		}
		cfg.Signer = *signer

		if cb.APITokenManagerLoader != nil {
			tokenManager, err := cb.APITokenManagerLoader()
			if err != nil {
				return nil, err
			}
			cfg.TokenManager = tokenManager
		}

		if cb.AuthClientLoader != nil {
			clients, err := cb.AuthClientLoader()
			if err != nil {
				return nil, err
			}
			cfg.Clients = clients
		}

		if err := cb.applyOIDC(cfg, auth); err != nil {
			return nil, err
		}
		cfg.cacheMappedBindingClaims()
	}

	if auth != nil && auth.DynamicClientRegistration != nil {
		dcrSpec := auth.DynamicClientRegistration
		ttl := 720 * time.Hour
		if dcrSpec.ClientTTL != "" {
			d, derr := time.ParseDuration(dcrSpec.ClientTTL)
			if derr != nil {
				return nil, derr
			}
			ttl = d
		}
		schemes := dcrSpec.AllowedRedirectSchemes
		if len(schemes) == 0 {
			schemes = slices.Clone(dcr.DefaultRedirectSchemes)
		}
		maxClients := dcrSpec.MaxClients
		if maxClients <= 0 {
			maxClients = 1000
		}
		cfg.DCR = DCRConfig{
			Enabled:                dcrSpec.Enabled,
			ClientTTL:              ttl,
			MaxClients:             maxClients,
			AllowedRedirectSchemes: schemes,
		}
		cfg.DCRStore = cb.buildDCRStore(cfg.DCR)
		if cfg.DCRStore != nil {
			// One record per subject; sized for many users on the in-memory
			// (dev) backend. valkey ignores the bound.
			cfg.DCRConsent = dcr.NewConsentStore(cb.CacheManager, cfg.DCR.ClientTTL, 100_000)
		}
	}

	return cfg, nil
}

// buildMintCapCache populates cfg.MintCapCache with the "cap" cache when mint
// token is enabled and a cache manager is available. That cache holds
// jti-keyed bounded-use counters provisioned at mint time
// (internal/host/mint_token.go) and decremented by the inbound middleware
// (WithAuthentication) on every request bearing a CapUsesClaim-marked token.
// Uncycled: true — these keys carry their own TTL (== the token's ttl)
// rather than the cache's default cycle.
func (cb *ConfigBuilder) buildMintCapCache(cfg *Config) {
	if !cfg.MintTokenEnabled || cb.CacheManager == nil {
		return
	}
	cfg.MintCapCache = cb.CacheManager.GetCache("cap", cache.CacheOptions{Uncycled: true})
}

// buildDCRStore constructs a DCR store when DCR is enabled and a cache is available.
func (cb *ConfigBuilder) buildDCRStore(dcrCfg DCRConfig) *dcr.Store {
	if !dcrCfg.Enabled || cb.CacheManager == nil {
		return nil
	}
	return dcr.NewStore(cb.CacheManager, cb.Issuer, dcrCfg.ClientTTL, dcrCfg.MaxClients)
}

// applyMintTokenPolicy resolves spec.auth.mintToken into cfg's MintToken*
// fields, applying defaults when unset. A nil or disabled policy leaves cfg
// unchanged (MintTokenEnabled stays false).
func applyMintTokenPolicy(cfg *Config, mintToken *kdexv1alpha1.MintToken) {
	if mintToken == nil || !mintToken.Enabled {
		return
	}
	cfg.MintTokenEnabled = true

	ttlCap := mintToken.TTLCapSeconds
	if ttlCap <= 0 {
		ttlCap = 60
	}
	cfg.MintTokenTTLCap = time.Duration(ttlCap) * time.Second

	// The REST /-/capabilities/mint surface has its own ceiling. Unset (zero)
	// inherits the MCP ttlCap resolved just above, so a host that never sets
	// capabilityTtlCapSeconds behaves exactly as it did before the field existed.
	capabilityTTLCap := mintToken.CapabilityTTLCapSeconds
	if capabilityTTLCap <= 0 {
		capabilityTTLCap = ttlCap
	}
	cfg.MintTokenCapabilityTTLCap = time.Duration(capabilityTTLCap) * time.Second

	usesCap := mintToken.UsesCap
	if usesCap <= 0 {
		usesCap = 32
	}
	cfg.MintTokenUsesCap = usesCap

	cfg.MintTokenDestructiveVerbs = mintToken.DestructiveVerbs
	if cfg.MintTokenDestructiveVerbs == nil {
		cfg.MintTokenDestructiveVerbs = []string{"delete", "own"}
	}

	cfg.MintTokenURLDelivery = mintToken.URLDelivery
}

func (c *Config) AddAuthentication(mux http.Handler, exchanger *Exchanger) http.Handler {
	if !c.IsAuthEnabled() {
		return mux
	}
	return c.WithAuthentication(exchanger)(mux)
}

// TokenPrefix returns this host's white-label API token prefix (empty when no
// TokenManager is configured or prefixing is off). Used by the Bearer auth path
// (both the WithAuthentication middleware and the proxy PAT bridge) to recognize
// a brand-prefixed PAT.
func (c *Config) TokenPrefix() string {
	if c == nil || c.TokenManager == nil {
		return ""
	}
	return c.TokenManager.TokenPrefix()
}

func (c *Config) IsAuthEnabled() bool {
	if c == nil || c.ActivePair == nil {
		return false
	}
	return true
}

func (c *Config) IsOIDCEnabled() bool {
	if c == nil || c.OIDC.ProviderURL == "" {
		return false
	}
	return true
}

func (c *Config) IsM2MEnabled() bool {
	if c == nil || c.ActivePair == nil || len(c.Clients) == 0 {
		return false
	}
	return true
}

// applyOIDC resolves the host's OIDC client configuration onto cfg. It is a
// no-op unless the host actually declares a provider.
//
// Extracted from Build rather than inlined: Build is already at the gocyclo
// ceiling, and this block is self-contained — it reads only the builder's
// loaders and the host's OIDCProvider, and writes only cfg.OIDC.
func (cb *ConfigBuilder) applyOIDC(cfg *Config, auth *kdexv1alpha1.Auth) error {
	if cb.OIDCClientConfigLoader == nil || auth.OIDCProvider == nil || auth.OIDCProvider.OIDCProviderURL == "" {
		return nil
	}

	oidcClientConfig, err := cb.OIDCClientConfigLoader()
	if err != nil {
		return err
	}

	// The redirect_uri must be ABSOLUTE. RFC 6749 §3.1.2 requires it, and OIDC
	// Core §3.1.2.1 requires it to match a pre-registered value exactly — which
	// a bare path can never do. golang.org/x/oauth2 emits whatever is in
	// RedirectURL verbatim, on both the authorize hop and the token exchange
	// (§4.1.3 requires the two to agree), so a relative value is rejected by the
	// provider at the very first step of the login flow, before the user ever
	// reaches a consent screen. See kdex-tech/host-manager#188.
	//
	// cb.Issuer is "<scheme>://<primary domain>", the same value the JWT `iss`
	// claim carries, so the redirect_uri and the issuer can never disagree about
	// which origin this host answers on.
	//
	// NOTE for multi-domain hosts: routing.domains is a list but redirect_uri is
	// a single registered value, so the callback always lands on domains[0]. A
	// user who arrives on a secondary domain is returned to the primary one.
	if cb.Issuer == "" {
		return fmt.Errorf(
			"an issuer is required to derive the OIDC redirect_uri; it must be absolute and there is nothing to build it from")
	}

	cfg.OIDC.BlockKey = getOrGenerate(oidcClientConfig.BlockKey)
	cfg.OIDC.ClientID = oidcClientConfig.ClientID
	cfg.OIDC.ClientSecret = oidcClientConfig.ClientSecret
	cfg.OIDC.IDTokenStore = idtoken.NewCacheIDTokenStore(cb.CacheManager, cfg.TokenTTL)
	cfg.OIDC.Name = oidcClientConfig.Name
	cfg.OIDC.ProviderURL = auth.OIDCProvider.OIDCProviderURL
	// Trim a trailing slash so the join can never double the separator: the
	// provider compares the URI byte-for-byte against what was registered, and
	// "https://host//-/oauth/callback" is a different URI that fails the match.
	cfg.OIDC.RedirectURL = strings.TrimSuffix(cb.Issuer, "/") + OAuthCallbackPath
	cfg.OIDC.Scopes = auth.OIDCProvider.Scopes

	// Default an empty roleBindingClaim to "sub" defensively (belt-and-suspenders
	// with the CRD default) so resolution never keys on an empty claim name.
	cfg.OIDC.RoleBindingClaim = auth.OIDCProvider.RoleBindingClaim
	if cfg.OIDC.RoleBindingClaim == "" {
		cfg.OIDC.RoleBindingClaim = "sub"
	}
	// A grant or mint-owned claim is the host's own output, never an identity
	// the IdP asserted, so no KDexRoleBinding can be keyed on it. See
	// kdex-tech/host-manager#311.
	if claim := cfg.OIDC.RoleBindingClaim; claim != "sub" && isMintOwnedClaim(claim) {
		return fmt.Errorf(
			"oidcProvider.roleBindingClaim %q names a claim the host mints (roles, entitlements, or a reserved claim); "+
				"bind on an identity claim the IdP asserts, such as sub or email", claim)
	}
	// Unset (nil) resolves to the SECURE default: require email_verified.
	cfg.OIDC.RequireEmailVerified = auth.OIDCProvider.RequireEmailVerified == nil ||
		*auth.OIDCProvider.RequireEmailVerified

	if cfg.OIDC.Name == "" {
		providerURL, err := url.Parse(cfg.OIDC.ProviderURL)
		if err != nil {
			return err
		}
		cfg.OIDC.Name = providerURL.Host
	}

	return nil
}

func getOrGenerate(blockKey string) string {
	if blockKey == "" {
		return rand.Text()
	}
	return blockKey
}
