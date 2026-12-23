package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/utils"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// revokeTTLDescription is the OpenAPI description of RevokeRequest.TTL. The
// revocation lifetime is built from apitoken.RevocationHorizon so the document
// cannot drift from the constant.
var revokeTTLDescription = fmt.Sprintf("Go duration that can lengthen a metadata revocation beyond its lifetime, max(%d years, the host's max_ttl), up to %d years; it never shortens one, and an unusable value is ignored. A revocation revokes the tokens issued up to it, so a key re-minted afterwards under the same name is valid.",
	apitoken.RevocationHorizon/(365*24*time.Hour), apitoken.MaxRevocationLifetime/(365*24*time.Hour))

// maxAPITokenRequestBytes caps API-token request bodies (mint, verify,
// revoke). These payloads are short metadata-only documents.
const maxAPITokenRequestBytes = 64 << 10

// The plain apitokens verbs (mint, revoke) act on the CALLER's own tokens.
// Acting on another subject's tokens takes one of these, scoped to the target
// subject (apitokens:<sub>:<verb>). They are distinct verbs so that the blanket
// self-service grant site charts bind to every authenticated subject --
// {resources: [apitokens], verbs: [mint, revoke]}, no resourceNames -- does not
// reach them; a role with verbs: [all] still does. GHSA-qp3j-f436-pggf.
const (
	// apitokenVerbImpersonate mints a token for another subject. The token
	// re-resolves THAT subject's roles on every request, so this is
	// impersonation, not a lesser key-management right.
	apitokenVerbImpersonate = "impersonate"
	// apitokenVerbRevoke revokes the caller's own tokens. A self-service
	// revoke spends the subject's revocation cap, so it is not free (#261).
	apitokenVerbRevoke = "revoke"
	// apitokenVerbRevokeAny revokes another subject's tokens.
	apitokenVerbRevokeAny = "revoke-any"
)

// A confidential client holding provisionedMintScope may mint API tokens for
// the subjects it provisioned. It is an opaque CLASS scope: it matches only by
// exact name, so no `all` verb or wildcard apitokens grant implies it, and it
// covers an open-ended, changing set of subjects that no instance grant
// (apitokens:<sub>:impersonate) can name. Which subjects is decided per mint
// by the target's auth.ProvisionedByClaim, a claim only host-manager reads,
// and only from the authority lookup (the first http lookup), so its name is
// fixed: the site's Lookup returns it, holding the provisioning client's id,
// for as long as the subject still belongs to that client.
// See kdex-tech/host-manager#237.
const provisionedMintScope = "apitokens_impersonate_provisioned"

type MintRequest struct {
	// Action is the action of the tokens to mint (metadata-based revocation).
	Action string `json:"act"`
	// Audience is the audience of the tokens to mint (metadata-based revocation).
	Audience string `json:"aud"`
	// Scope is the scope of the tokens to mint (metadata-based revocation).
	Scope string `json:"scp"`
	// Sub is the subject of the tokens to mint (metadata-based revocation).
	Sub string `json:"sub"`
	// TTL is the token lifetime, a Go duration. Absent: 24h, capped at the
	// host's maxTTL. Unparseable, non-positive or above maxTTL: refused (400).
	TTL string `json:"ttl"`
}

type MintResponse struct {
	Token string `json:"token"`
}

type VerifyRequest struct {
	Token string `json:"token"`
}

// revokeAllField is RevokeRequest.All's JSON name, for the OpenAPI schema.
const revokeAllField = "all"

// RevokeRequest is the request body for the token revocation endpoint.
type RevokeRequest struct {
	// Action is the action of the tokens to revoke (metadata-based revocation).
	Action string `json:"act"`
	// All revokes Sub on this host as of now: every API token issued for it
	// on any audience, whatever its act, including keys nobody recorded, and
	// every credential that authenticated before it can no longer mint
	// another. It takes sub and nothing else. See kdex-tech/host-manager#257.
	All bool `json:"all"`
	// Audience is the audience of the tokens to revoke (metadata-based revocation).
	Audience string `json:"aud"`
	// Sub is the subject of the tokens to revoke (metadata-based revocation).
	Sub string `json:"sub"`
	// TTL lengthens a metadata revocation beyond its lifetime,
	// max(apitoken.RevocationHorizon, maxTTL) (TokenManager.RevocationTTL),
	// up to apitoken.MaxRevocationLifetime; it can never shorten one. An
	// unusable value is ignored.
	TTL string `json:"ttl"`
	// Token is the full signed token to revoke.
	Token string `json:"token"`
}

// RevokeResponse is the response body for the token revocation endpoint.
type RevokeResponse struct {
	// Status is the result of the revocation request.
	Status string `json:"status"`
}

// apitokenRevokeHandler handles token revocation requests.
// A caller holding apitokens:<self>:revoke revokes its own tokens, and one
// holding apitokens:<target>:revoke-any another subject's.
func (hh *HostHandler) apitokenRevokeHandler(w http.ResponseWriter, r *http.Request) {
	log := logf.FromContext(r.Context())

	if r.Method != http.MethodPost {
		log.Error(nil, "Method not allowed")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	ac, ok := auth.GetAuthContext(r.Context())
	if !ok {
		log.V(1).Info("no auth context; rejecting")
		denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
		return
	}

	requestingSub, err := ac.GetSubject()
	if err != nil || requestingSub == "" {
		log.V(1).Info("no subject in auth context; rejecting")
		denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
		return
	}

	var req RevokeRequest
	if err := kdexhttp.DecodeJSONBody(w, r, maxAPITokenRequestBytes, &req); err != nil {
		log.Error(err, "Failed to decode request body")
		http.Error(w, "Failed to decode request body", kdexhttp.DecodeErrorStatus(err))
		return
	}

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if hh.authConfig == nil || hh.authConfig.TokenManager == nil {
		log.Error(nil, "Token manager not configured")
		http.Error(w, "Token manager not configured", http.StatusNotImplemented)
		return
	}

	// The store work below runs under hh.mu.RLock, so it is bounded: a hung
	// store fails this request (revocation_store_timeout), not the host.
	storeCtx, cancel := context.WithTimeout(r.Context(), apitoken.RevocationStoreTimeout)
	defer cancel()

	targetSub := ""
	if req.All {
		// An aud would read as "this audience only", which all is not.
		if req.Sub == "" || req.Audience != "" || req.Action != "" || req.Token != "" {
			log.V(1).Info("revoke-all refused: it takes sub only")
			http.Error(w, "all takes sub, and none of aud, act or token: it revokes every audience", http.StatusBadRequest)
			return
		}
		targetSub = req.Sub
	} else if req.Token != "" {
		// Revocation extracts subject from a token regardless of which
		// audience it was minted for — the token is being inspected,
		// not used for authentication on the current request. Skip the
		// audience check by passing "". See kdex-tech/host-manager#69.
		data, err := hh.authConfig.TokenManager.ValidateToken(storeCtx, req.Token, "")
		if errors.Is(err, context.DeadlineExceeded) {
			log.Info("revoke refused: the revocation store timed out", "subject", requestingSub)
			writeRevocationRefusal(w, err)
			return
		}
		if err != nil {
			log.Error(err, "Invalid token provided for revocation")
			http.Error(w, "Invalid token", http.StatusBadRequest)
			return
		}
		targetSub = data.Subject
	} else if req.Audience != "" && req.Sub != "" && req.Action != "" {
		targetSub = req.Sub
	} else {
		log.Error(nil, "Neither token nor full metadata provided for revocation")
		http.Error(w, "Neither token nor full metadata provided", http.StatusBadRequest)
		return
	}

	if !hh.authorizeRevokeLocked(w, r, log, ac, requestingSub, targetSub) {
		return
	}

	if refusal := hh.revokeMetadataRefusalLocked(req, targetSub == requestingSub); refusal != nil {
		log.V(1).Info("revoke refused: metadata outside the rule",
			"subject", requestingSub, "target", targetSub, "reason", refusal.Reason)
		writeMetadataRefusal(w, refusal)
		return
	}

	// A revocation of another subject's keys is recorded in that subject's
	// set, flagged revoke-any, but never counts toward its cap nor is
	// refused at it (#261).
	var opts []apitoken.RevokeOption
	if targetSub != requestingSub {
		opts = append(opts, apitoken.RevokeAny())
	}
	err = hh.revokeLocked(storeCtx, log, req, opts)
	if refusal, refused := writeRevocationRefusal(w, err); refused {
		// The cap is policy, expected traffic (#181); the 503s are not.
		l := log
		if refusal.Reason == apitoken.ReasonRevocationLimit {
			l = log.V(1)
		}
		l.Info("revoke refused", "subject", requestingSub, "target", targetSub,
			"reason", refusal.Reason, "cap", apitoken.RevocationCap)
		return
	}
	if err != nil {
		msg := "Failed to revoke tokens by metadata"
		if req.Token != "" {
			msg = "Failed to revoke token"
		}
		log.Error(err, msg, "all", req.All)
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(RevokeResponse{Status: "revoked"}); err != nil {
		log.Error(err, "Failed to encode response")
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

// authorizeRevokeLocked decides whether the caller (requestingSub, ac) may
// revoke targetSub's tokens, and writes the refusal when it may not. Every
// form takes an entitlement for the TARGET subject: revoke for the caller's
// own keys, revoke-any for another subject's. A self-service revoke spends
// the subject's revocation cap (#261), so a credential of the subject that
// may not revoke (an OAuth token consented only openid, a narrow client
// token) cannot lock the subject out of minting. Caller holds hh.mu.RLock.
func (hh *HostHandler) authorizeRevokeLocked(w http.ResponseWriter, r *http.Request, log logr.Logger, ac auth.AuthContext, requestingSub, targetSub string) bool {
	// Keyed on the TARGET subject. It was keyed on requestingSub, so a
	// grant scoped to the caller's own name -- or the blanket self-service
	// revoke grant -- revoked anyone's tokens.
	verb := apitokenVerbRevoke
	if targetSub != requestingSub {
		verb = apitokenVerbRevokeAny
	}
	requirement := kdexv1alpha1.SecurityRequirement{
		"bearer": []string{"apitokens:" + verb},
	}
	authorized, err := hh.authChecker.CheckAccess(
		r.Context(),
		"apitokens",
		targetSub,
		[]kdexv1alpha1.SecurityRequirement{requirement},
		verb,
	)
	if err != nil || !authorized {
		// The V(1) is right for the POLICY case: an under-entitled
		// caller is expected traffic, not a fault (#181). It is wrong
		// for the ERROR case -- a checker outage at an auth gate would
		// otherwise leave no V(0) trace and render silently as a policy
		// 403. Same split the function proxy makes.
		if err != nil {
			log.Error(err, "revoke authorization check failed",
				"subject", requestingSub, "target", targetSub, "verb", verb)
		} else {
			log.V(1).Info("revoke denied: caller lacks the entitlement",
				"subject", requestingSub, "target", targetSub, "verb", verb)
		}
		// Derived once, on the denial path only. This gate runs through
		// CheckAccess, which parses its own copy internally, so there is
		// nothing in scope to hand Classify.
		denial.Write(w, r, denial.Opts{
			Outcome: denial.Classify(
				r.Context(), hh.authChecker,
				hh.authChecker.GetParsedEntitlements(r.Context()),
				"apitokens", targetSub, verb),
			// Locked: the caller holds hh.mu.RLock.
			Issuer: hh.issuerAddressLocked(),
		})
		return false
	}

	// A user host JWT whose OAuth scope withholds a family a PAT carries
	// may not mint one, so it may not spend the mint headroom either: the
	// self-service revoke is refused exactly as the mint is (#334, #261).
	if targetSub == requestingSub {
		if withheld, refused := auth.PATMintWithheldScope(ac); refused {
			log.V(1).Info("revoke refused: the caller's OAuth scope withholds a family an API token carries",
				"subject", requestingSub, "withheld", withheld)
			denial.Write(w, r, denial.Opts{Outcome: denial.InsufficientScope, Issuer: hh.issuerAddressLocked()})
			return false
		}
	}
	return true
}

// revokeLocked writes the revocation req asks for: of its token, of its
// subject (all), or of its metadata key. Caller holds hh.mu.
func (hh *HostHandler) revokeLocked(ctx context.Context, log logr.Logger, req RevokeRequest, opts []apitoken.RevokeOption) error {
	tm := hh.authConfig.TokenManager
	if req.Token != "" {
		return tm.RevokeToken(ctx, req.Token, opts...)
	}
	// The TokenManager raises any ttl to its revocation lifetime, so a
	// caller can lengthen a revocation but never shorten one. An unusable
	// ttl could only have lengthened it, so it is ignored rather than
	// allowed to fail a security action.
	ttl := revokeTTL(log, req.TTL)
	if req.All {
		return tm.RevokeSubject(ctx, req.Sub, ttl)
	}
	return tm.RevokeByMetadata(ctx, req.Audience, req.Sub, req.Action, ttl, opts...)
}

// revokeTTL is a revoke's requested ttl: zero (the revocation's own
// lifetime) when requested is empty or not a positive Go duration, which is
// logged and ignored.
func revokeTTL(log logr.Logger, requested string) time.Duration {
	if requested == "" {
		return 0
	}
	parsed, err := time.ParseDuration(requested)
	if err != nil || parsed <= 0 {
		log.V(1).Info("ignoring an unusable revocation ttl", "ttl", requested)
		return 0
	}
	return parsed
}

// provisionedVerdict is the outcome of the provisioned-subject check.
type provisionedVerdict int

const (
	// notProvisioned: the caller does not qualify, or the Lookup does not
	// attribute the subject to it.
	notProvisioned provisionedVerdict = iota
	// provisionedByCaller: the Lookup attributes the subject to the caller.
	provisionedByCaller
	// provisionedUnknown: the caller qualifies, but the Lookup was unavailable.
	provisionedUnknown
)

// checkProvisioned decides whether caller may mint for target under
// provisionedMintScope.
//   - The caller must be a configured client authenticating as itself with
//     client_credentials. Because #243 refuses every user identity named
//     like a client, no user session can pass, even one holding the scope.
//   - The target must not itself name a client, or the token would carry that
//     client's KDexRoleBindings: the PAT paths resolve roles by sub, and the
//     mint records a sub naming a client as a Client (#243, #255).
//   - Ownership is the target's auth.ProvisionedByClaim, resolved live so that
//     claiming the account ends the client's right on the next mint.
//
// Callers must not hold hh.mu: it is taken here only to read the checker and
// the exchanger, never across the Lookup. See kdex-tech/host-manager#237.
func (hh *HostHandler) checkProvisioned(ctx context.Context, ac auth.AuthContext, caller, target string) provisionedVerdict {
	if client, ok := ac.ClientCredentialsSubject(); !ok || client != caller {
		return notProvisioned
	}

	hh.mu.RLock()
	holds := hh.authChecker.HoldsScope(ctx, provisionedMintScope)
	exchanger := hh.authExchanger
	hh.mu.RUnlock()
	if !holds || !exchanger.IsConfiguredClient(caller) || exchanger.NamesClient(target) {
		return notProvisioned
	}

	// target names no client (NamesClient above), so this is a User's Lookup:
	// a Client takes none (auth.takesBackendLookup).
	claims, err := exchanger.ResolveSubjectClaimsLive(target)
	if err != nil {
		logf.FromContext(ctx).Error(err, "could not resolve a subject's provisioning",
			"client", caller, "subject", target)
		return provisionedUnknown
	}
	if provisionedBy, _ := claims[auth.ProvisionedByClaim].(string); provisionedBy == caller {
		return provisionedByCaller
	}
	return notProvisioned
}

func (hh *HostHandler) apitokenDiscoveryHandler(w http.ResponseWriter, r *http.Request) {
	log := logf.FromContext(r.Context())

	if r.Method != http.MethodGet {
		log.Error(nil, "Method not allowed")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	keys := []map[string]string{}

	for _, keyPair := range hh.authConfig.TokenManager.KeyPairs() {
		pubStr := "k4.public." + base64.RawURLEncoding.EncodeToString(keyPair.PublicKey.ExportBytes())

		keys = append(keys, map[string]string{
			"kid": keyPair.KeyId,
			"alg": "v4.public",
			"key": pubStr,
		})
	}

	doc := map[string]any{
		"keys": keys,
	}
	// Published so a client can choose a valid mint ttl without guessing
	// (host-manager#238). Absent when mint lifetimes are unbounded.
	if maxTTL := hh.authConfig.TokenManager.MaxTTL(); maxTTL > 0 {
		doc["max_ttl"] = maxTTL.String()
	}

	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(doc)
	if err != nil {
		log.Error(err, "Failed to encode response")
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

// apitokenMintHandler mints a stateless API token. A caller holding
// apitokens:<self>:mint mints for itself; minting for another subject takes
// apitokens:<sub>:impersonate, or, for a configured client minting for a
// subject its Lookup attributes to it, provisionedMintScope (checkProvisioned).
func (hh *HostHandler) apitokenMintHandler(w http.ResponseWriter, r *http.Request) {
	log := logf.FromContext(r.Context())

	if r.Method != http.MethodPost {
		log.Error(nil, "Method not allowed")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// With no authenticated subject there is no "self" to mint for, whatever
	// anonymousEntitlements grant -- the same two checks revoke makes.
	ac, ok := auth.GetAuthContext(r.Context())
	if !ok {
		log.V(1).Info("no auth context; rejecting")
		denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
		return
	}

	requestingSub, err := ac.GetSubject()
	if err != nil || requestingSub == "" {
		log.V(1).Info("no subject in auth context; rejecting")
		denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
		return
	}

	var req MintRequest
	if err := kdexhttp.DecodeJSONBody(w, r, maxAPITokenRequestBytes, &req); err != nil {
		log.Error(err, "Failed to decode request body")
		http.Error(w, "Failed to decode request body", kdexhttp.DecodeErrorStatus(err))
		return
	}

	audience := req.Audience
	if audience == "" {
		log.Error(nil, "aud is required")
		http.Error(w, "aud is required", http.StatusBadRequest)
		return
	}

	subject := req.Sub
	if subject == "" {
		log.Error(nil, "sub is required")
		http.Error(w, "sub is required", http.StatusBadRequest)
		return
	}

	verb := "mint"
	if subject != requestingSub {
		verb = apitokenVerbImpersonate
	}
	requirement := kdexv1alpha1.SecurityRequirement{
		"bearer": []string{"apitokens:" + verb},
	}

	hh.mu.RLock()
	authorized, err := hh.authChecker.CheckAccess(
		r.Context(),
		"apitokens",
		subject,
		[]kdexv1alpha1.SecurityRequirement{requirement},
		verb,
	)
	hh.mu.RUnlock()

	// Only a denied impersonation consults the provisioned path. Its Lookup is
	// live network I/O, so it runs with hh.mu released: under the read lock a
	// pending host reconfiguration would stall every other reader.
	provisioned := false
	if err == nil && !authorized && verb == apitokenVerbImpersonate {
		switch hh.checkProvisioned(r.Context(), ac, requestingSub, subject) {
		case provisionedByCaller:
			authorized = true
			provisioned = true
			log.Info("minting an API token for a provisioned subject",
				"client", requestingSub, "subject", subject, "scope", provisionedMintScope)
		case provisionedUnknown:
			w.Header().Set("Retry-After", "5")
			http.Error(w, "the subject's provisioning could not be checked", http.StatusServiceUnavailable)
			return
		case notProvisioned:
		}
	}

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if err != nil || !authorized {
		// V(1) for the policy denial (#181), Error for a checker failure --
		// see the same split in apitokenRevokeHandler above.
		if err != nil {
			log.Error(err, "mint authorization check failed",
				"subject", requestingSub, "target", subject, "verb", verb)
		} else {
			log.V(1).Info("mint denied",
				"subject", requestingSub, "target", subject, "verb", verb)
		}
		// Derived once, on the denial path only -- see the same shape in
		// apitokenRevokeHandler above.
		denial.Write(w, r, denial.Opts{
			Outcome: denial.Classify(
				r.Context(), hh.authChecker,
				hh.authChecker.GetParsedEntitlements(r.Context()),
				"apitokens", subject, verb),
			// Locked: hh.mu.RLock is held from above.
			Issuer: hh.issuerAddressLocked(),
		})
		return
	}

	// A PAT carries its subject's full roles and entitlements and the
	// backend's email and profile claims unconfined, so a user host JWT
	// whose OAuth scope withholds any of those families cannot mint one: a
	// client the user consented `openid entitlements` would otherwise hand
	// itself everything the user holds (#334). The refusal is the
	// entitlement refusal's 403. First-party sessions, client_credentials
	// callers and PATs are unaffected (auth.PATMintWithheldScope).
	if withheld, refused := auth.PATMintWithheldScope(ac); refused {
		log.V(1).Info("mint refused: the caller's OAuth scope withholds a family an API token carries",
			"subject", requestingSub, "target", subject, "withheld", withheld)
		denial.Write(w, r, denial.Opts{Outcome: denial.InsufficientScope, Issuer: hh.issuerAddressLocked()})
		return
	}

	if hh.authConfig.TokenManager == nil {
		log.Error(nil, "Token manager not configured")
		http.Error(w, "Token manager not configured", http.StatusNotImplemented)
		return
	}

	// The store work below runs under hh.mu.RLock, so it is bounded: a hung
	// store fails this request (revocation_store_timeout), not the host.
	storeCtx, cancel := context.WithTimeout(r.Context(), apitoken.RevocationStoreTimeout)
	defer cancel()

	// A subject revoked on this host (revoke with all) cannot mint itself a
	// key with a credential that authenticated before the revocation: a live
	// session would otherwise outlast the cutoff and hand its keys to a
	// re-signup. Minting for another subject is that principal's own act and
	// is decided above. kdex-tech/host-manager#257.
	if subject == requestingSub {
		if refused, status := hh.mintFromRevokedCredential(storeCtx, ac); refused {
			if errors.Is(storeCtx.Err(), context.DeadlineExceeded) {
				log.Info("mint refused: the revocation store timed out", "subject", subject)
				writeRevocationRefusal(w, storeCtx.Err())
				return
			}
			log.V(1).Info("mint refused: the subject was revoked after this credential authenticated", "subject", subject)
			http.Error(w, http.StatusText(status), status)
			return
		}
	}

	// The aud, sub and act name the key's revocation entry. They take the
	// rule the self-service metadata revoke takes, so a key minted here can
	// always be revoked by metadata, and the entry is unambiguous (#261,
	// #260). Checked after every authorization refusal above, so a caller
	// who may not mint learns nothing from it.
	if refusal := hh.checkTokenMetadataLocked(audience, subject, req.Action); refusal != nil {
		log.V(1).Info("mint refused: metadata outside the rule",
			"subject", requestingSub, "reason", refusal.Reason)
		writeMetadataRefusal(w, refusal)
		return
	}

	// An absent ttl defaults to 24h, capped at the host's maximum. A ttl that
	// is unreadable, non-positive, or above the maximum is refused rather than
	// replaced, so the caller never holds a token that expires sooner than it
	// asked for (host-manager#238).
	ttl, ok := mintTTL(hh.authConfig.TokenManager, req.TTL)
	if !ok {
		log.V(1).Info("mint refused: unusable ttl", "subject", requestingSub, "ttl", req.TTL)
		http.Error(w, "ttl must be a positive Go duration such as 2160h", http.StatusBadRequest)
		return
	}

	// The PAT records its subject's kind (#255). A self-mint's subject is the
	// caller, whose credential carries its kind and passed the veto
	// (VetoCredential) at the gate that accepted it. Another subject's kind
	// is what it is now: a provisioned subject is never named like a client
	// (checkProvisioned), so it is a User, and an impersonated one is
	// classified.
	//
	// An impersonated subject is vetoed here, before anything is minted, as
	// the PAT about to be issued now: a PAT the veto refuses is refused at
	// every site that accepts one, so minting it would hand back a dead
	// credential. That is, for instance, a mint for a removed client the
	// registry remembers, or for a dcr_ id: each classifies as a Client that
	// is not configured. It stays a 400, not the 401 of a refused credential:
	// what is refused is the target, not the caller's credential. The veto
	// logs the refusal; the answer names neither the rule's subject nor the
	// sub (#215).
	callerKind := hh.authExchanger.ContextSubjectKind(ac)
	var kind kdexv1alpha1.SubjectKind
	if subject == requestingSub {
		kind = callerKind
	} else {
		kind = hh.authExchanger.SubjectKindOf(subject)
		if hh.authExchanger.VetoCredential(subject, kind, time.Now().Unix(), auth.SiteAPITokenMint) != nil {
			http.Error(w, "sub cannot hold an API token on this host: current config refuses its kind", http.StatusBadRequest)
			return
		}
	}

	token, expires, err := hh.authConfig.TokenManager.MintStatelessKeyExpiring(storeCtx, audience, subject, kind, req.Action, req.Scope, ttl)
	if writeMintRefusal(w, log, err, requestingSub, subject) {
		return
	}
	if err != nil {
		log.Error(err, "Failed to mint token")
		http.Error(w, "Failed to mint token", http.StatusInternalServerError)
		return
	}

	// The audit line of a mint, keyed as its refusals above are, so one grep
	// finds both (#334). It carries what identifies the key (the jti, the
	// revocation key derived from aud, sub and act) and never the token, its
	// signature, or the subject's identity claims. audience, action and scope
	// are the caller's free text, so each is quoted only up to
	// mintLogFieldLimit bytes; the jti is over the whole values.
	logMintSucceeded(log, func(l logr.Logger) {
		l.Info("mint succeeded",
			"subject", requestingSub, "subjectKind", string(callerKind),
			"method", mintAuthMethod(r.Context(), ac, provisioned),
			"target", subject, "targetKind", string(kind), "verb", verb,
			"audience", utils.TruncateUTF8(audience, mintLogFieldLimit),
			"action", utils.TruncateUTF8(req.Action, mintLogFieldLimit),
			"scope", utils.TruncateUTF8(req.Scope, mintLogFieldLimit),
			"expires", expires.UTC().Format(time.RFC3339),
			"jti", apitoken.GenerateJTI(audience, subject, req.Action))
	})

	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(MintResponse{Token: token})
	if err != nil {
		log.Error(err, "Failed to encode response")
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

// writeMintRefusal answers a mint the TokenManager refused for a reason the
// caller can act on, and reports whether it did: a ttl above the host
// maximum (400), or a revocation refusal (writeRevocationRefusal: the cap's
// 429, the settling, contended and store-timeout 503s). Its log lines carry
// the caller (subject) and the token's subject (target).
func writeMintRefusal(w http.ResponseWriter, log logr.Logger, err error, subject, target string) bool {
	if errors.Is(err, apitoken.ErrTTLExceedsMax) {
		log.V(1).Info("mint refused: ttl above the host maximum",
			"subject", subject, "target", target, "error", err.Error())
		http.Error(w, err.Error(), http.StatusBadRequest)
		return true
	}
	refusal, refused := writeRevocationRefusal(w, err)
	if !refused {
		return false
	}
	// The cap and the margin are policy, expected traffic (#181); a
	// store timeout is not.
	l := log.V(1)
	if refusal.Reason == apitoken.ReasonRevocationStoreTimeout {
		l = log
	}
	l.Info("mint refused", "subject", subject, "target", target,
		"reason", refusal.Reason, "retryAfter", refusal.RetryAfter, "cap", apitoken.RevocationCap)
	return true
}

// mintTTL is a mint's lifetime: 24h capped at the host's maximum when
// requested is empty, else requested, which must be a positive Go duration
// (ok false otherwise). A requested ttl above the maximum is refused later,
// by the TokenManager (apitoken.ErrTTLExceedsMax).
func mintTTL(tm *apitoken.TokenManager, requested string) (time.Duration, bool) {
	if requested == "" {
		return tm.CapTTL(24 * time.Hour), true
	}
	ttl, err := time.ParseDuration(requested)
	return ttl, err == nil && ttl > 0
}

// mintLogFieldLimit caps, in bytes, each caller-written field (audience,
// action, scope) a mint's audit line quotes: the request body allows 64 KiB
// of scope, and an audience is as long as the longest the host issues, which
// a V(1) line on every mint should not amplify. act is capped at
// apitokenMaxActBytes, below this limit.
const mintLogFieldLimit = 256

// logMintSucceeded has write log a mint's audit line at V(1), calling it,
// and so building the line's fields, only when that level is on: off by
// default, the line then costs nothing. write logs its key/value pairs as the
// refusal lines do, as call arguments.
func logMintSucceeded(log logr.Logger, write func(logr.Logger)) {
	if l := log.V(1); l.Enabled() {
		write(l)
	}
}

// Values of the "method" key on a mint's audit line: how the caller
// authenticated, or, for mintMethodProvisionedSubject, the path that
// authorized it.
const (
	mintMethodClientCredentials  = "client_credentials"
	mintMethodHostJWT            = "host_jwt"
	mintMethodProvisionedSubject = "provisioned_subject"
	mintMethodSessionCookie      = "session_cookie"
	mintMethodUnknown            = "unknown"
)

// mintAuthMethod names how a mint's caller authenticated, for its audit line:
// the provisioned-subject path when that authorized it, a client_credentials
// token, else the source the authentication middleware recorded -- the
// session cookie, or a host JWT presented as a bearer. A PAT is no identity
// at the mint route (it does not opt in to WithAPITokenIdentity).
func mintAuthMethod(ctx context.Context, ac auth.AuthContext, provisioned bool) string {
	if provisioned {
		return mintMethodProvisionedSubject
	}
	if _, ok := ac.ClientCredentialsSubject(); ok {
		return mintMethodClientCredentials
	}
	switch auth.AuthSourceFromContext(ctx) {
	case auth.COOKIE:
		return mintMethodSessionCookie
	case auth.AuthSourceHeader:
		return mintMethodHostJWT
	}
	return mintMethodUnknown
}

// mintFromRevokedCredential reports whether ac's credential predates its
// subject's revocation (auth.Config.CredentialPredatesRevocation), and the
// status to refuse with: 403, or 503 when the revocation store cannot be
// read. Caller holds hh.mu.RLock or otherwise owns hh.authConfig.
func (hh *HostHandler) mintFromRevokedCredential(ctx context.Context, ac auth.AuthContext) (bool, int) {
	revoked, err := hh.authConfig.CredentialPredatesRevocation(ctx, ac)
	if err != nil {
		logf.FromContext(ctx).Error(err, "could not check the subject's revocation")
		return true, http.StatusServiceUnavailable
	}
	if revoked {
		return true, http.StatusForbidden
	}
	return false, 0
}

func (hh *HostHandler) apitokenVerifyHandler(w http.ResponseWriter, r *http.Request) {
	log := logf.FromContext(r.Context())

	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req VerifyRequest
	if err := kdexhttp.DecodeJSONBody(w, r, maxAPITokenRequestBytes, &req); err != nil {
		http.Error(w, "Invalid request body", kdexhttp.DecodeErrorStatus(err))
		return
	}

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if hh.authConfig.TokenManager == nil {
		http.Error(w, "Token manager not configured", http.StatusInternalServerError)
		return
	}

	tokenString := req.Token
	if after, ok := strings.CutPrefix(tokenString, "Bearer "); ok {
		tokenString = after
	}

	// Verify enforces the host's own audience: a token minted for a
	// different audience must NOT be considered valid for use here.
	// Pre-#69 this defaulted to "accept any audience" — confused-deputy.
	data, err := hh.authConfig.TokenManager.ValidateToken(r.Context(), tokenString, hh.authConfig.Audience)
	if err != nil {
		log.Error(err, "Token verification failed")
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}
	// The veto (#255, Ruling 14): a PAT whose kind current config contradicts
	// -- its client since removed, or a User named like a client -- is not
	// live, and verifies exactly as an invalid or revoked one does. The veto
	// logs the refusal without the sub.
	if hh.authExchanger.VetoPAT(data, auth.SiteAPITokenVerify) != nil {
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(data)
	if err != nil {
		log.Error(err, "Failed to encode response")
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}
}

func (hh *HostHandler) apitokensHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if hh.authConfig == nil || hh.authConfig.TokenManager == nil {
		return
	}

	discoveryPath := "/.well-known/pks.json"
	mux.HandleFunc("GET "+discoveryPath, hh.apitokenDiscoveryHandler)

	mintPath := "/-/apitokens/mint"
	apiTokenHandler := hh.authConfig.AddAuthentication(http.HandlerFunc(hh.apitokenMintHandler), hh.authExchanger)
	mux.Handle("POST "+mintPath, apiTokenHandler)

	verifyPath := "/-/apitokens/verify"
	apitokenVerifyHandler := hh.authConfig.AddAuthentication(http.HandlerFunc(hh.apitokenVerifyHandler), hh.authExchanger)
	mux.Handle("POST "+verifyPath, apitokenVerifyHandler)

	revokePath := "/-/apitokens/revoke"
	apitokenRevokeHandler := hh.authConfig.AddAuthentication(http.HandlerFunc(hh.apitokenRevokeHandler), hh.authExchanger)
	mux.Handle("POST "+revokePath, apitokenRevokeHandler)

	hh.registerPath(discoveryPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: discoveryPath,
			Paths: map[string]ko.PathItem{
				discoveryPath: {
					Description: "Returns the public keys for verifying PASETO tokens in a format similar to JWKS but for PASETO v4.public keys.",
					Get: &openapi.Operation{
						Description: "GET the public keys for PASETO verification",
						OperationID: "apitoken-discovery-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"keys": &openapi.SchemaRef{
												Value: &openapi.Schema{
													Items: &openapi.SchemaRef{
														Value: &openapi.Schema{
															Properties: openapi.Schemas{
																"alg": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
																"key": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
																"kid": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
															},
															Type: &openapi.Types{openapi.TypeObject},
														},
													},
													Type: &openapi.Types{openapi.TypeArray},
												},
											},
											"max_ttl": &openapi.SchemaRef{Value: &openapi.Schema{
												Description: "The longest ttl /-/apitokens/mint accepts, as a Go duration. Absent when mint lifetimes are unbounded.",
												Type:        &openapi.Types{openapi.TypeString},
											}},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("PASETO Public Keys"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "PASETO Public Keys Discovery",
						Tags:    []string{"system", "apitoken", "auth"},
					},
					Summary: "PASETO public keys discovery",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(mintPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: mintPath,
			Paths: map[string]ko.PathItem{
				mintPath: {
					Description: "Mints a new stateless PASETO API token for a given subject and audience.",
					Post: &openapi.Operation{
						Description: "POST to mint a new PASETO API token",
						OperationID: "apitoken-mint-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/json": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"act": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenActDescription, Type: &openapi.Types{openapi.TypeString}}},
													"aud": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenAudDescription, Type: &openapi.Types{openapi.TypeString}}},
													"scp": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
													"sub": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenSubDescription, Type: &openapi.Types{openapi.TypeString}}},
													"ttl": &openapi.SchemaRef{Value: &openapi.Schema{
														Description: "Token lifetime as a Go duration. Defaults to 24h, capped at the host's max_ttl (see /.well-known/pks.json). A ttl that is unparseable (Go has no day unit: send 2160h, not 90d), not positive, or above max_ttl is refused with 400.",
														Type:        &openapi.Types{openapi.TypeString},
													}},
												},
												Required: []string{"act", "aud", "sub"},
												Type:     &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "Mint request body",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"token": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Minted PASETO Token"),
							}),
							openapi.WithStatus(400, metadataRefusalResponse(
								"Bad request. An aud, act or sub outside the rule is refused with this JSON body and a machine-readable reason (invalid_aud, invalid_act or invalid_sub); the other refusals (an unreadable body, a missing aud or sub, an unusable ttl, a sub that cannot hold a token) are plain text.")),
							openapi.WithStatus(http.StatusTooManyRequests, revocationLimitResponse(
								"The subject is at its revocation cap: a mint is refused when the subject already holds the most per-key revocations, so that the key it hands out can always be revoked. "+revocationLimitDescription)),
							// An anonymous caller now gets 401 + a challenge,
							// not the 403 this endpoint used to answer for
							// every denial. /-/openapi is the denial
							// contract's load-bearing dependency -- retiring
							// the anti-enumeration 404 is only safe because
							// the spec already publishes every path -- so a
							// spec that misdescribes the host's own auth
							// endpoints undercuts the whole design.
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(403, &openapi.ResponseRef{
								Value: &openapi.Response{
									Description: new("Forbidden"),
								},
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
							openapi.WithStatus(503, revocationSettlingResponse(
								"Retry after Retry-After (seconds). A re-mint of a key (the same aud, sub and act) inside the 2 s skew margin of its fresh per-key revocation is refused with this JSON body and reason revocation_settling: the token would be revoked on arrival (#250). A revocation store that does not answer within 5 s is refused with reason revocation_store_timeout and Retry-After 1; nothing was minted. The other 503s are plain text: the Lookup that attributes a provisioned subject, or the revocation store, could not be read.")),
						),
						// Alternatives: mint for yourself, impersonate to mint
						// for another subject, or mint as a client for a
						// subject it provisioned.
						Security: &openapi.SecurityRequirements{
							openapi.SecurityRequirement{
								"bearer": {"apitokens:mint"},
							},
							openapi.SecurityRequirement{
								"bearer": {"apitokens:" + apitokenVerbImpersonate},
							},
							// A client minting for a subject its Lookup
							// attributes to it (provisioned_by). See #237.
							openapi.SecurityRequirement{
								"bearer": {provisionedMintScope},
							},
						},
						Summary: "Mint PASETO API Token",
						Tags:    []string{"system", "apitoken", "auth"},
					},
					Summary: "Mint PASETO API token",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(verifyPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: verifyPath,
			Paths: map[string]ko.PathItem{
				verifyPath: {
					Description: "Verifies a PASETO API token and returns its decoded claims.",
					Post: &openapi.Operation{
						Description: "POST to verify a PASETO API token",
						OperationID: "apitoken-verify-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/json": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"token": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
												},
												Required: []string{"token"},
												Type:     &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "Verify request body",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"act": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"aud": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"exp": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeInteger}}},
											"iat": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeInteger}}},
											"iss": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"jti": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"kid": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"knd": &openapi.SchemaRef{Value: &openapi.Schema{
												Description: "The kind of the token's subject (User or Client). Absent on a token minted before tokens recorded it.",
												Type:        &openapi.Types{openapi.TypeString},
											}},
											"nbf": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeInteger}}},
											"scp": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
											"sub": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Verified Token Claims"),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Verify PASETO API Token",
						Tags:    []string{"system", "apitoken", "auth"},
					},
					Summary: "Verify PASETO API token",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(revokePath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: revokePath,
			Paths: map[string]ko.PathItem{
				revokePath: {
					Description: "Revokes PASETO API tokens by their signed string or metadata.",
					Post: &openapi.Operation{
						Description: "POST to revoke PASETO API tokens",
						OperationID: "apitoken-revoke-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/json": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"act": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenActDescription, Type: &openapi.Types{openapi.TypeString}}},
													revokeAllField: &openapi.SchemaRef{Value: &openapi.Schema{
														Description: "Revoke sub on this host as of now: every API token issued for it on any audience, whatever its act, including keys that were never recorded; a refresh token or session that authenticated before it can no longer mint or refresh. Takes sub only. A credential from a later authentication (a re-signup, or a re-login, including a silent one through the upstream IdP, whose session this does not end) is valid. Authorized like a metadata revoke: your own subject, or apitokens:<sub>:revoke-any. It is not counted against the per-key revocation cap, and it compacts the per-key revocations of sub it supersedes (those stored at or before it), which frees the cap. Enforced by host-manager v0.28.0 or later; a replica on an earlier version ignores it.",
														Type:        &openapi.Types{openapi.TypeBoolean},
													}},
													"aud": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenAudDescription, Type: &openapi.Types{openapi.TypeString}}},
													"sub": &openapi.SchemaRef{Value: &openapi.Schema{Description: apitokenSubDescription, Type: &openapi.Types{openapi.TypeString}}},
													"token": &openapi.SchemaRef{Value: &openapi.Schema{
														Description: "The full signed token to revoke. It is not checked against the aud and act rule: it names a token the caller already holds.",
														Type:        &openapi.Types{openapi.TypeString},
													}},
													"ttl": &openapi.SchemaRef{Value: &openapi.Schema{
														Description: revokeTTLDescription,
														Type:        &openapi.Types{openapi.TypeString},
													}},
												},
												Type: &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "Revoke request body",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"status": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Revocation Confirmation"),
							}),
							openapi.WithStatus(400, metadataRefusalResponse(
								"Bad request. In the metadata form {aud, sub, act}, an aud, act or sub outside the rule is refused with this JSON body and a machine-readable reason (invalid_aud, invalid_act or invalid_sub): a revoke of your own subject takes the mint rule, so it accepts every aud and act a mint accepted; a revoke of another subject (revoke-any) takes the length caps only. The other refusals (an unreadable body, an invalid token, an incomplete form) are plain text.")),
							openapi.WithStatus(http.StatusTooManyRequests, revocationLimitResponse(
								"The subject is at its revocation cap: a revoke of your own subject (metadata or token form) of a key not yet revoked is refused; a repeat of a revoked key never is, and a revoke of another subject (revoke-any) is recorded in that subject's revocations but never counted toward its cap nor refused. "+revocationLimitDescription)),
							// 401 for an anonymous caller, same as mint
							// above -- pre-existing omission, same reason.
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(403, &openapi.ResponseRef{
								Value: &openapi.Response{
									Description: new("Forbidden"),
								},
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
							openapi.WithStatus(503, revocationContendedResponse(
								"Retry after Retry-After (1 second). A per-key revoke (metadata or token form, self-service or revoke-any) whose update of the subject's revocation count kept losing to concurrent revokes of the same subject is refused with this JSON body and reason revocation_contended; nothing was revoked. A revocation store that does not answer within 5 s is refused with reason revocation_store_timeout; nothing was revoked.")),
						),
						// Alternatives: revoke your own tokens, or
						// revoke-any for another subject's.
						Security: &openapi.SecurityRequirements{
							openapi.SecurityRequirement{
								"bearer": {"apitokens:revoke"},
							},
							openapi.SecurityRequirement{
								"bearer": {"apitokens:" + apitokenVerbRevokeAny},
							},
						},
						Summary: "Revoke PASETO API Token",
						Tags:    []string{"system", "apitoken", "auth"},
					},
					Summary: "Revoke PASETO API token",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}
