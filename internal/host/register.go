package host

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	openapi "github.com/getkin/kin-openapi/openapi3"

	"github.com/kdex-tech/host-manager/internal/auth/dcr"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
)

// oauthRegisterPath is the RFC 7591 registration endpoint, advertised as
// `registration_endpoint` in the authorization-server metadata.
const oauthRegisterPath = "/-/oauth/register"

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// maxRegisterRequestBytes bounds an RFC 7591 registration body.
	maxRegisterRequestBytes = 16 << 10
)

type registerRequest struct {
	RedirectURIs            []string `json:"redirect_uris"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	Scope                   string   `json:"scope"`
	ClientName              string   `json:"client_name"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
}

func (hh *HostHandler) registerHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if hh.authConfig == nil || !hh.authConfig.DCR.Enabled || hh.authConfig.DCRStore == nil {
		return // DCR off: endpoint absent → 404, anti-enum preserved
	}
	// Construct the abuse-guardrail limiter exactly once per HostHandler.
	// registerHandler is invoked on every RebuildMux, so we must not reset
	// the token buckets on each call (that would defeat the global cap).
	hh.registerLimiterOnce.Do(func() {
		if hh.registerLimiter == nil {
			hh.registerLimiter = newRegisterLimiter(hh.authConfig.DCR.MaxClients)
		}
	})
	mux.HandleFunc("POST "+oauthRegisterPath, hh.oauthRegisterHandler)

	// Documented from INSIDE the DCR guard, deliberately. The endpoint only
	// exists when DCR is enabled, and its absence is load-bearing (see the
	// early return above), so publishing it unconditionally would describe a
	// path that 404s and undo the anti-enumeration property. Clients discover
	// it via `registration_endpoint` in the AS metadata either way; this is for
	// the OpenAPI document, which every other /-/ system endpoint appears in.
	hh.registerPath(oauthRegisterPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: oauthRegisterPath,
			Paths: map[string]ko.PathItem{
				oauthRegisterPath: {
					Description: "OAuth2 Dynamic Client Registration (RFC 7591). Unauthenticated and rate limited.",
					Post: &openapi.Operation{
						Description: "POST client metadata to register a new public OAuth2 client. " +
							"The server forces token_endpoint_auth_method=none, response_types=[\"code\"] and PKCE, " +
							"and narrows grant_types to the redirect-based pair; redirect_uris are filtered to the " +
							"schemes this host allows rather than rejected wholesale (RFC 7591 §3.2.1).",
						OperationID: "oauth-register-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/json": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"redirect_uris":              stringArraySchema("Redirect URIs to register. Entries whose scheme this host does not allow are dropped; a request with no allowed entry is rejected."),
													"grant_types":                stringArraySchema("Requested grants. Filtered to authorization_code and refresh_token."),
													"response_types":             stringArraySchema("Requested response types. Forced to [\"code\"]."),
													"scope":                      stringSchema("Space-delimited scopes. Stored as the client's ALLOWED scope set, so it caps what the client may later request; omit it to leave the client unrestricted."),
													"client_name":                stringSchema("Human-readable client name."),
													"token_endpoint_auth_method": stringSchema("Requested auth method. Forced to \"none\" — DCR clients are always public."),
												},
												Required: []string{"redirect_uris"},
												Type:     &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "RFC 7591 client metadata",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("201", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"client_id":                  stringSchema("The issued client identifier."),
											"redirect_uris":              stringArraySchema("The redirect URIs actually registered — the allowed subset of those requested."),
											"grant_types":                stringArraySchema("The grants actually granted."),
											"response_types":             stringArraySchema("Always [\"code\"]."),
											"scope":                      stringSchema("The registered scope, if any."),
											"client_name":                stringSchema("The registered client name, if any."),
											"token_endpoint_auth_method": stringSchema("Always \"none\"."),
											"created_at": {
												Value: &openapi.Schema{
													Description: "Unix seconds at which the registration was issued.",
													Type:        &openapi.Types{openapi.TypeInteger},
												},
											},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("The registered client. No client_secret is issued — DCR clients are public."),
							}),
							// RFC 7591 §3.2.2 error shape, not the host's generic
							// problem responses, so the referenced components are
							// deliberately not reused here.
							openapi.WithName("400", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									registrationErrorSchema(),
									[]string{"application/json"},
								),
								Description: new("invalid_redirect_uri when no requested redirect_uri uses an allowed scheme, or invalid_client_metadata for a malformed body."),
							}),
							openapi.WithName("429", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									registrationErrorSchema(),
									[]string{"application/json"},
								),
								Description: new("temporarily_unavailable: the per-IP or global registration rate limit was exceeded. Carries Retry-After."),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: "#/components/responses/InternalServerError",
							}),
						),
						Summary: "Register an OAuth2 client",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "Dynamic Client Registration",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func stringSchema(description string) *openapi.SchemaRef {
	return &openapi.SchemaRef{
		Value: &openapi.Schema{
			Description: description,
			Type:        &openapi.Types{openapi.TypeString},
		},
	}
}

func stringArraySchema(description string) *openapi.SchemaRef {
	return &openapi.SchemaRef{
		Value: &openapi.Schema{
			Description: description,
			Items: &openapi.SchemaRef{
				Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}},
			},
			Type: &openapi.Types{openapi.TypeArray},
		},
	}
}

// registrationErrorSchema is the RFC 7591 §3.2.2 registration error body that
// writeRegisterError emits.
func registrationErrorSchema() *openapi.Schema {
	return &openapi.Schema{
		Properties: openapi.Schemas{
			"error":             stringSchema("RFC 7591 error code."),
			"error_description": stringSchema("Human-readable detail."),
		},
		Type: &openapi.Types{openapi.TypeObject},
	}
}

func (hh *HostHandler) oauthRegisterHandler(w http.ResponseWriter, r *http.Request) {
	// Abuse guardrails (RFC 7591 open registration). The GLOBAL limiter is
	// the authoritative, non-spoofable guard; the per-IP limiter is
	// best-effort defense-in-depth (its key is derived from spoofable
	// headers — see clientIP / register_limiter.go).
	if rl := hh.registerLimiter; rl != nil {
		// Best-effort per-IP check first so an abusive single source is
		// throttled without consuming the shared global budget.
		if !rl.allowIP(clientIP(r)) {
			writeRegisterRateLimited(w, perIPRetryAfterSeconds)
			return
		}
		if !rl.allowGlobal() {
			writeRegisterRateLimited(w, globalRetryAfterSeconds)
			return
		}
	}

	var req registerRequest
	// RFC 7591 metadata is open-ended, so fields this server does not use are
	// ignored rather than refused.
	if err := kdexhttp.DecodeJSONBodyAllowingUnknownFields(w, r, maxRegisterRequestBytes, &req); err != nil {
		if status := kdexhttp.DecodeErrorStatus(err); status != http.StatusBadRequest {
			writeRegisterError(w, status, "invalid_client_metadata", "request body too large")
			return
		}
		writeRegisterError(w, http.StatusBadRequest, "invalid_client_metadata", "malformed JSON")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeRegisterError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris required")
		return
	}
	// Filter, don't fail. A native client (e.g. Cursor) registers several
	// redirect_uris at once — a loopback URI alongside a custom-scheme one —
	// expecting the AS to keep whichever it supports. RFC 7591 §3.2.1 lets the
	// server return an adjusted redirect_uris set, so keep the allowed subset
	// and pin only that; reject the whole request only when NONE is allowed,
	// rather than letting one unsupported scheme sink an otherwise-valid
	// registration.
	allowedRedirects := dcr.FilterRedirectURIs(req.RedirectURIs, hh.authConfig.DCR.AllowedRedirectSchemes)
	if len(allowedRedirects) == 0 {
		writeRegisterError(w, http.StatusBadRequest, "invalid_redirect_uri", "no redirect_uri with an allowed scheme")
		return
	}
	// Dynamic Client Registration is UNAUTHENTICATED and forces
	// token_endpoint_auth_method="none" below, so everything it issues is a
	// credential-less PUBLIC client that any party can mint and freely re-mint
	// under a fresh client_id. The grant_types it hands out therefore cannot be
	// whatever the caller asked for.
	//
	// Honoring a client-supplied `password` produced an unauthenticated,
	// unattributable password-guessing surface: valid credentials were still
	// required, so this was never an auth bypass, but free client_id rotation
	// defeats per-client throttling and leaves no accountability. The password
	// grant is removed in OAuth 2.1 and discouraged by RFC 9700 §2.4.
	// client_credentials is excluded for a different reason: a forced-public
	// client holds no secret, so it has nothing to authenticate with.
	//
	// Restricting to the redirect-based pair costs the flow DCR exists for
	// nothing -- zero-touch MCP-client onboarding uses authorization_code
	// throughout. See GHSA-hm9g-w2cw-j7gg.
	//
	// Filter rather than fail, matching the redirect_uris handling above
	// (RFC 7591 §3.2.1 lets the server return adjusted metadata): a client
	// asking for a supported grant alongside an unsupported one still gets
	// registered for what it can actually use. Omitting grant_types gets the
	// default pair.
	grants := dcr.FilterGrantTypes(req.GrantTypes)
	if len(grants) == 0 {
		// Nothing survived. Registering it anyway would hand back a working
		// client for a grant the caller never asked for, so say no instead.
		writeRegisterError(w, http.StatusBadRequest, "invalid_client_metadata",
			"grant_types must include at least one of: "+strings.Join(dcr.SupportedGrantTypes, ", "))
		return
	}
	// maxClients (DCR.MaxClients) is enforced as the GLOBAL limiter's burst
	// size (see newRegisterLimiter): it bounds registrations admitted per
	// burst window, NOT the count of simultaneously live clients. A true
	// live cap needs a cache SCAN/atomic-decrement primitive cache.Cache
	// does not provide; a create-only counter would overcount expiring
	// clients and could permanently wedge registration. The refilling token
	// bucket has no permanent-lockout path. TTL continues to bound growth.
	client, err := hh.authConfig.DCRStore.Register(r.Context(), dcr.Client{
		RedirectURIs:            allowedRedirects,
		GrantTypes:              grants,
		ResponseTypes:           []string{"code"},
		Scope:                   req.Scope,
		ClientName:              req.ClientName,
		TokenEndpointAuthMethod: "none", // forced public
	})
	if err != nil {
		writeRegisterError(w, http.StatusInternalServerError, "server_error", "could not persist client")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(client)
}

// writeRegisterRateLimited emits an RFC 7591-shaped error with HTTP 429 and
// an advisory Retry-After header (seconds).
func writeRegisterRateLimited(w http.ResponseWriter, retryAfterSeconds int) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	writeRegisterError(w, http.StatusTooManyRequests, "temporarily_unavailable",
		"registration rate limit exceeded; retry later")
}

func writeRegisterError(w http.ResponseWriter, code int, errCode, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": errCode, "error_description": desc})
}
