package host

import (
	"encoding/json"
	"fmt"
	"net/http"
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

// The machine-readable reasons of a metadata refusal (a 400).
const (
	refusalInvalidAud = "invalid_aud"
	refusalInvalidAct = "invalid_act"
	refusalInvalidSub = "invalid_sub"
)

// metadataRefusal is a refused aud, sub or act: its reason and a message for
// a person.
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

// writeMetadataRefusal answers a refused aud, sub or act with a 400 whose
// JSON body carries the reason. The other refusals of the API token
// endpoints stay plain text; this is the only JSON error shape they have.
func writeMetadataRefusal(w http.ResponseWriter, refusal *metadataRefusal) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(refusal)
}
