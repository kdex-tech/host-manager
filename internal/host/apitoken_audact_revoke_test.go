package host

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// kdex-tech/host-manager#261, #260: the metadata revoke {aud, sub, act}
// takes the mint rule on the self-service path, and length caps only on the
// revoke-any path (Ray, Q8).

var revokeAnyGrant = []any{"apitokens::all"}

// Self-service: every row mint refuses, revoke refuses with the same reason.
func TestApitokenRevoke_SelfServiceMetadataTakesTheMintRule(t *testing.T) {
	for name, tc := range mintRefusedRows {
		t.Run(name, func(t *testing.T) {
			hh, _ := audActHost(t)
			rr := revokeAs(t, hh, "alice", selfServiceGrant,
				RevokeRequest{Audience: tc.req.Audience, Sub: "alice", Action: tc.req.Action})
			if tc.req.Action == "" {
				// An empty act is not a metadata revoke at all: refused
				// as before, plain text.
				expectStatus(t, rr, http.StatusBadRequest)
				return
			}
			expectRefused(t, rr, tc.reason)
		})
	}
}

func TestApitokenRevoke_SelfServiceSubLengthCap(t *testing.T) {
	hh, _ := audActHost(t)
	expectStatus(t, revokeAs(t, hh, audActSubAtCap, selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: audActSubAtCap, Action: "key-1"}), http.StatusOK)
	expectRefused(t, revokeAs(t, hh, audActSubAboveCap, selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: audActSubAboveCap, Action: "key-1"}), "invalid_sub")
}

// revoke-any skips the allowlist and the act charset: knowdrive-site's
// apikey-revoker revokes stored keys whose aud the host may no longer route,
// and treats any non-2xx as fatal. It keeps the length caps.
func TestApitokenRevoke_RevokeAnyTakesLengthCapsOnly(t *testing.T) {
	ok := map[string]RevokeRequest{
		"unrouted aud":      {Audience: audActForeignAud, Sub: "bob", Action: "key-1"},
		"bare aud":          {Audience: "aud", Sub: "bob", Action: "key-1"},
		"act with ':'":      {Audience: audActAudA, Sub: "bob", Action: "y:ACT"},
		"act with a space":  {Audience: audActAudA, Sub: "bob", Action: "a b"},
		"aud of 2048 bytes": {Audience: strings.Repeat("a", 2048), Sub: "bob", Action: "key-1"},
		"act of 128 bytes":  {Audience: audActAudA, Sub: "bob", Action: audActAct128},
		"sub of 1024 bytes": {Audience: audActAudA, Sub: audActSubAtCap, Action: "key-1"},
	}
	for name, req := range ok {
		t.Run(name, func(t *testing.T) {
			hh, _ := audActHost(t)
			expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant, req), http.StatusOK)
		})
	}

	refused := map[string]struct {
		req    RevokeRequest
		reason string
	}{
		"aud of 2049 bytes": {RevokeRequest{Audience: strings.Repeat("a", 2049), Sub: "bob", Action: "key-1"}, "invalid_aud"},
		"act of 129 bytes":  {RevokeRequest{Audience: audActAudA, Sub: "bob", Action: audActAct129}, "invalid_act"},
		"sub of 1025 bytes": {RevokeRequest{Audience: audActAudA, Sub: audActSubAboveCap, Action: "key-1"}, "invalid_sub"},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			hh, _ := audActHost(t)
			expectRefused(t, revokeAs(t, hh, "root", revokeAnyGrant, tc.req), tc.reason)
		})
	}
}

// One table drives both handlers: every aud and act a mint accepted is
// accepted by the metadata revoke, self-service and revoke-any, and the
// revoke takes effect. eum's mint-failure cleanup depends on it.
func TestApitokenRevoke_AcceptsWhatMintAccepted(t *testing.T) {
	for name, mr := range mintAcceptedRows {
		for _, revoker := range []struct {
			name         string
			caller       string
			entitlements []any
		}{
			{"self-service", "alice", selfServiceGrant},
			{"revoke-any", "root", revokeAnyGrant},
		} {
			t.Run(name+"/"+revoker.name, func(t *testing.T) {
				hh, tm := audActHost(t)
				mr.Sub = "alice"
				rr := mintReqAs(t, hh, "alice", selfServiceGrant, mr)
				expectStatus(t, rr, http.StatusOK)
				var resp MintResponse
				if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
					t.Fatal(err)
				}

				expectStatus(t, revokeAs(t, hh, revoker.caller, revoker.entitlements,
					RevokeRequest{Audience: mr.Audience, Sub: mr.Sub, Action: mr.Action}), http.StatusOK)
				if _, err := tm.ValidateToken(t.Context(), resp.Token, mr.Audience); err == nil {
					t.Fatal("the minted token still validates after its metadata revoke")
				}
			})
		}
	}
}

// #260: (A, "x", "y:ACT") and (A, "x:y", "ACT") both hash "A:x:y:ACT". The
// act rule refuses the first on the self-service path, so subject x cannot
// revoke subject x:y's key. The victim key is minted on the TokenManager:
// the entitlement checker answers 403 to an HTTP self-mint by a subject
// whose name holds ':' (its grant check is over apitokens:<sub>:mint), but
// keys for such subjects can exist (minted before that, or internally).
func TestApitokenRevoke_Issue260CrossSubjectCollisionIsRefused(t *testing.T) {
	hh, tm := audActHost(t)
	victim, err := tm.MintStatelessKey(audActAudA, "x:y", kdexv1alpha1.SubjectKindUser, "ACT", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	expectRefused(t, revokeAs(t, hh, "x", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "x", Action: "y:ACT"}), "invalid_act")
	if _, err := tm.ValidateToken(t.Context(), victim, audActAudA); err != nil {
		t.Fatalf("x:y's key was revoked by subject x: %v", err)
	}
}

// The residual Ray accepted (#260): with routing domains h and h:8443, the
// allowlisted auds "https://h" and "https://h:8443" differ by a ':' suffix,
// so (https://h, "8443:x", ACT) and (https://h:8443, "x", ACT) both hash
// "https://h:8443:x:ACT". It took a subject named "8443:x" revoking by
// self-service metadata. Since the self-service revoke takes
// apitokens:<sub>:revoke (#261), it is no longer reachable here: the
// entitlement check refuses every subject whose name holds a ':', as it
// already refused that subject's mint. This test records both halves; if
// the revoke ever succeeds again, update the README and this test.
func TestApitokenRevoke_PortQualifiedDomainResidualCollision(t *testing.T) {
	hh, tm := audActHost(t, "h", "h:8443")
	rr := mintReqAs(t, hh, "x", selfServiceGrant, MintRequest{Audience: "https://h:8443", Sub: "x", Action: "ACT"})
	expectStatus(t, rr, http.StatusOK)
	var resp MintResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}

	expectStatus(t, mintReqAs(t, hh, "8443:x", selfServiceGrant,
		MintRequest{Audience: "https://h", Sub: "8443:x", Action: "ACT"}), http.StatusForbidden)
	expectStatus(t, revokeAs(t, hh, "8443:x", selfServiceGrant,
		RevokeRequest{Audience: "https://h", Sub: "8443:x", Action: "ACT"}), http.StatusForbidden)
	if _, err := tm.ValidateToken(t.Context(), resp.Token, "https://h:8443"); err != nil {
		t.Fatalf("the residual collision revoked x's key: %v", err)
	}
}

// The token form is not aud- or act-checked: it revokes a token the caller
// already holds. An old token whose act carries ':' stays revocable by it.
func TestApitokenRevoke_TokenFormIsNotMetadataChecked(t *testing.T) {
	hh, tm := audActHost(t)
	old, err := tm.MintStatelessKey(audActForeignAud, "alice", kdexv1alpha1.SubjectKindUser, "y:ACT", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{Token: old}), http.StatusOK)
	if _, err := tm.ValidateToken(t.Context(), old, audActForeignAud); err == nil {
		t.Fatal("the token still validates after a token revoke")
	}
}
