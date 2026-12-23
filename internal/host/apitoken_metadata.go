package host

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
)

// The metadata of an API token -- {aud, sub, act} -- names its revocation
// key, apitoken.GenerateJTI(aud, sub, act) = sha256("aud:sub:act"). Mint and
// the metadata revoke check it with the same rule (checkTokenMetadataLocked),
// so that a revoke is never refused for metadata a mint accepted, and so that
// the key is unambiguous: act carries no ':' and aud is one the host issues.
// kdex-tech/host-manager#261, #260.
const (
	// apitokenMaxAudBytes caps aud on the revoke-any path, which skips the
	// allowlist. Every allowlisted aud is a URI the host serves.
	apitokenMaxAudBytes = 2048
	// apitokenMaxSubBytes caps sub on every path. Its charset is free.
	apitokenMaxSubBytes = 1024
	// apitokenMaxActBytes caps act on every path.
	apitokenMaxActBytes = 128
)

// The machine-readable reasons of a metadata refusal (a 400), of the
// revocation cap's refusal (a 429), and of a mint inside a revocation's skew
// margin (a 503), and of a revoke whose counter update stayed contended (a
// 503).
const (
	refusalInvalidAud          = "invalid_aud"
	refusalInvalidAct          = "invalid_act"
	refusalInvalidSub          = "invalid_sub"
	refusalRevocationLimit     = "revocation_limit"
	refusalRevocationSettling  = "revocation_settling"
	refusalRevocationContended = "revocation_contended"
)

// metadataRefusal is a refused aud, sub or act, or a refusal at the
// revocation cap: its reason and a message for a person.
type metadataRefusal struct {
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// validAPITokenAction reports whether act is 1 to apitokenMaxActBytes bytes
// of [A-Za-z0-9._-]. It excludes ':', the separator of GenerateJTI.
func validAPITokenAction(act string) bool {
	if act == "" || len(act) > apitokenMaxActBytes {
		return false
	}
	for i := 0; i < len(act); i++ {
		c := act[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// checkTokenMetadataLengths is the length-only check the revoke-any path
// takes. It does not refuse an empty field: each handler requires its own.
func checkTokenMetadataLengths(aud, sub, act string) *metadataRefusal {
	if len(aud) > apitokenMaxAudBytes {
		return &metadataRefusal{refusalInvalidAud, fmt.Sprintf("aud is longer than %d bytes", apitokenMaxAudBytes)}
	}
	if len(sub) > apitokenMaxSubBytes {
		return &metadataRefusal{refusalInvalidSub, fmt.Sprintf("sub is longer than %d bytes", apitokenMaxSubBytes)}
	}
	if len(act) > apitokenMaxActBytes {
		return &metadataRefusal{refusalInvalidAct, fmt.Sprintf("act is longer than %d bytes", apitokenMaxActBytes)}
	}
	return nil
}

// checkTokenMetadataLocked is the one rule mint and the self-service
// metadata revoke share: the length caps, an act that validAPITokenAction
// accepts, and an aud the host issues tokens for (issuesAudienceLocked).
// Caller must hold hh.mu.
func (hh *HostHandler) checkTokenMetadataLocked(aud, sub, act string) *metadataRefusal {
	if refusal := checkTokenMetadataLengths(aud, sub, act); refusal != nil {
		return refusal
	}
	if !validAPITokenAction(act) {
		return &metadataRefusal{refusalInvalidAct,
			fmt.Sprintf("act must be 1 to %d bytes of A-Z, a-z, 0-9, '.', '_' or '-'", apitokenMaxActBytes)}
	}
	if !hh.issuesAudienceLocked(aud) {
		return &metadataRefusal{refusalInvalidAud,
			"aud must be an audience this host issues tokens for: scheme://domain of one of its routing domains, or one of its oauth2 resources"}
	}
	return nil
}

// issuesAudienceLocked reports whether aud is an audience the host issues
// tokens for: scheme://domain for EVERY routing domain (the host audience,
// auth.Config.Audience, is the first), or an oauth2 resource audience. The
// domains are the host spec SetHost published, the source the issuer is
// built from, never the request's Host header. Caller must hold hh.mu.
func (hh *HostHandler) issuesAudienceLocked(aud string) bool {
	if hh.host != nil {
		for _, domain := range hh.host.Routing.Domains {
			if aud == hh.scheme+"://"+domain {
				return true
			}
		}
	}
	return hh.oauth2ResourceAudiences()[aud]
}

// revokeMetadataRefusalLocked checks a revoke's metadata form {aud, sub,
// act}. The token and all forms are not checked: a token revoke names a
// token the caller already holds, and all takes sub only.
//   - self (the caller revokes its own keys): the mint rule,
//     checkTokenMetadataLocked, so a revoke is never refused for what a mint
//     accepted, and subject x cannot name x:y's key (#260).
//   - revoke-any (another subject, authorized by apitokens:<sub>:revoke-any):
//     the length caps only. knowdrive-site's apikey-revoker revokes stored
//     keys whose aud the host may no longer route and treats any non-2xx as
//     fatal; a caller who may revoke any subject gains nothing from the
//     cross-subject ambiguity. User-approved (#261, Ray Q8).
//
// Caller must hold hh.mu.
func (hh *HostHandler) revokeMetadataRefusalLocked(req RevokeRequest, self bool) *metadataRefusal {
	if req.All || req.Token != "" {
		return nil
	}
	if self {
		return hh.checkTokenMetadataLocked(req.Audience, req.Sub, req.Action)
	}
	return checkTokenMetadataLengths(req.Audience, req.Sub, req.Action)
}

// writeMetadataRefusal answers a refused aud, sub or act with a 400 whose
// JSON body carries the reason. The other refusals of the API token
// endpoints stay plain text, except the revocation cap's
// (writeRevocationLimit), which takes this shape.
func writeMetadataRefusal(w http.ResponseWriter, refusal *metadataRefusal) {
	writeRefusal(w, http.StatusBadRequest, refusal)
}

// writeRevocationLimit answers a revoke or mint refused at the subject's
// revocation cap (apitoken.ErrRevocationLimit) with a 429 and the reason
// revocation_limit. It sets no Retry-After: the cap frees up only when
// entries expire or a revoke-all compacts them, not on a retry (#261).
func writeRevocationLimit(w http.ResponseWriter) {
	writeRefusal(w, http.StatusTooManyRequests, &metadataRefusal{refusalRevocationLimit,
		fmt.Sprintf("the subject holds %d per-key revocations, the most this host keeps; they free up as they expire, or when the subject is revoked with all", apitoken.RevocationCap)})
}

// writeRevocationSettling answers a mint refused inside a fresh per-key
// revocation's skew margin (apitoken.ErrRevocationSettling) with a 503, a
// Retry-After of the time left (RetryAfterSeconds: whole seconds, rounded
// up, at least 1), and the reason revocation_settling (#250).
func writeRevocationSettling(w http.ResponseWriter, settling *apitoken.RevocationSettlingError) {
	w.Header().Set("Retry-After", strconv.Itoa(settling.RetryAfterSeconds()))
	writeRefusal(w, http.StatusServiceUnavailable, &metadataRefusal{refusalRevocationSettling,
		"the key was revoked moments ago, and a token minted now would be revoked with it; retry after Retry-After"})
}

// writeRevocationContended answers a revoke whose counter update lost every
// retry to concurrent revokes of the same subject
// (apitoken.ErrRevocationContended) with a 503, Retry-After: 1 and the
// reason revocation_contended. Nothing was written; a retry succeeds once
// the burst passes.
func writeRevocationContended(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	writeRefusal(w, http.StatusServiceUnavailable, &metadataRefusal{refusalRevocationContended,
		"the subject's revocations kept changing under concurrent revokes, and nothing was revoked; retry after Retry-After"})
}

// revocationContendedResponse is the OpenAPI 503 of revoke
// (writeRevocationContended).
func revocationContendedResponse(description string) *openapi.ResponseRef {
	return refusalResponse(description, refusalRevocationContended)
}

func writeRefusal(w http.ResponseWriter, status int, refusal *metadataRefusal) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(refusal)
}

// The OpenAPI descriptions of the metadata fields, built from the limits so
// the document cannot drift from them.
var (
	apitokenAudDescription = fmt.Sprintf("An audience this host issues tokens for: scheme://domain of any of its routing domains, or an oauth2 resource audience (issuer + basePath, or basePath). Anything else is refused with 400 invalid_aud. A revoke of another subject (revoke-any) accepts any aud of at most %d bytes.",
		apitokenMaxAudBytes)
	apitokenActDescription = fmt.Sprintf("1 to %d bytes of A-Z, a-z, 0-9, '.', '_' or '-' (no ':'), else 400 invalid_act. A revoke of another subject (revoke-any) accepts any act of at most %d bytes.",
		apitokenMaxActBytes, apitokenMaxActBytes)
	apitokenSubDescription = fmt.Sprintf("At most %d bytes, else 400 invalid_sub.", apitokenMaxSubBytes)
)

// metadataRefusalResponse is the OpenAPI 400 of mint and revoke: the JSON
// refusal of an aud, act or sub, beside their plain-text 400s.
func metadataRefusalResponse(description string) *openapi.ResponseRef {
	return refusalResponse(description, refusalInvalidAud, refusalInvalidAct, refusalInvalidSub)
}

// revocationLimitResponse is the OpenAPI 429 of mint and revoke
// (writeRevocationLimit).
func revocationLimitResponse(description string) *openapi.ResponseRef {
	return refusalResponse(description, refusalRevocationLimit)
}

// revocationLimitDescription is what the 429 of mint and revoke shares,
// built from the cap so the document cannot drift from it.
var revocationLimitDescription = fmt.Sprintf("A subject holds at most %d self-service per-key revocations (a revoke of its own keys, metadata or token form); a revoke-any of its keys by another principal is recorded but never counts toward the cap, and the subject-wide revocation (all) is not counted. The refusal carries reason revocation_limit and no Retry-After: the count goes down only as revocations expire (after max(the revocation horizon, the host's max_ttl)) or when the subject is revoked with all, which compacts the per-key revocations it supersedes.",
	apitoken.RevocationCap)

// revocationSettlingResponse is the OpenAPI 503 of mint: the JSON refusal of
// a re-mint inside a revocation's skew margin (writeRevocationSettling),
// beside the plain-text 503s of the same endpoint, named in description.
func revocationSettlingResponse(description string) *openapi.ResponseRef {
	return refusalResponse(description, refusalRevocationSettling)
}

// refusalResponse is a JSON refusal response whose reason is one of reasons.
func refusalResponse(description string, reasons ...any) *openapi.ResponseRef {
	return &openapi.ResponseRef{Value: &openapi.Response{
		Description: &description,
		Content: openapi.NewContentWithSchema(&openapi.Schema{
			Properties: openapi.Schemas{
				"reason": &openapi.SchemaRef{Value: &openapi.Schema{
					Description: "Machine-readable reason of the refusal.",
					Enum:        reasons,
					Type:        &openapi.Types{openapi.TypeString},
				}},
				"message": &openapi.SchemaRef{Value: &openapi.Schema{Type: &openapi.Types{openapi.TypeString}}},
			},
			Type: &openapi.Types{openapi.TypeObject},
		}, []string{"application/json"}),
	}}
}
