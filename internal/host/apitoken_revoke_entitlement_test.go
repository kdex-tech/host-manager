package host

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The quad's security S1 (#261): a self-service revoke spends the subject's
// revocation cap, so it takes the apitokens:revoke grant for the caller's
// own subject, through the same CheckAccess shape as the revoke-any branch,
// and a user host JWT whose OAuth scope withholds a family a PAT carries is
// refused exactly as mint refuses it (auth.PATMintWithheldScope). Every
// self-service form takes both: metadata, token and all.

// grantlessCaller holds an unrelated grant and no apitokens:revoke.
var grantlessCaller = []any{"apitokens::mint", "functions::read"}

// selfRevokeForms are the three self-service revoke forms for alice, built
// on tm (the token form needs a live token of hers).
func selfRevokeForms(t *testing.T, tm *apitoken.TokenManager) map[string]RevokeRequest {
	t.Helper()
	own, err := tm.MintStatelessKey(crossSubjectAud, "alice", kdexv1alpha1.SubjectKindUser, "by-token", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]RevokeRequest{
		"metadata": {Audience: crossSubjectAud, Sub: "alice", Action: "key-1"},
		"token":    {Token: own},
		"all":      {All: true, Sub: "alice"},
	}
}

func revokeWithContext(t *testing.T, hh *HostHandler, ac auth.AuthContext, rr RevokeRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(rr)
	req := httptest.NewRequest(http.MethodPost, "/-/apitokens/revoke", bytes.NewBuffer(body))
	req = req.WithContext(auth.SetAuthContext(req.Context(), ac))
	rec := httptest.NewRecorder()
	hh.apitokenRevokeHandler(rec, req)
	return rec
}

func TestApitokenRevoke_SelfServiceNeedsTheRevokeGrant(t *testing.T) {
	for _, form := range []string{"metadata", "token", "all"} {
		t.Run(form, func(t *testing.T) {
			hh, tm := crossSubjectHost(t)
			req := selfRevokeForms(t, tm)[form]

			rr := revokeAs(t, hh, "alice", grantlessCaller, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: a credential without apitokens:revoke self-revoked (body %q)", rr.Code, rr.Body.String())
			}
			if form == "token" {
				if _, err := tm.ValidateToken(t.Context(), req.Token, crossSubjectAud); err != nil {
					t.Fatalf("the refused revoke revoked the token: %v", err)
				}
			}
		})
	}
}

func TestApitokenRevoke_SelfServiceGrantHolderRevokesEveryForm(t *testing.T) {
	for _, grant := range [][]any{selfServiceGrant, {"apitokens:alice:revoke"}} {
		for _, form := range []string{"metadata", "token", "all"} {
			t.Run(form, func(t *testing.T) {
				hh, tm := crossSubjectHost(t)
				rr := revokeAs(t, hh, "alice", grant, selfRevokeForms(t, tm)[form])
				if rr.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200 for %v (body %q)", rr.Code, grant, rr.Body.String())
				}
			})
		}
	}
}

// A grant scoped to another subject does not cover the caller's own keys.
func TestApitokenRevoke_SelfServiceGrantIsScopedToTheTarget(t *testing.T) {
	hh, tm := crossSubjectHost(t)
	rr := revokeAs(t, hh, "alice", []any{"apitokens:bob:revoke"}, selfRevokeForms(t, tm)["metadata"])
	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403: apitokens:bob:revoke revoked alice's key", rr.Code)
	}
}

func TestApitokenRevoke_ScopeWithheldJWTIsRefused(t *testing.T) {
	for _, form := range []string{"metadata", "token", "all"} {
		t.Run(form, func(t *testing.T) {
			hh, tm := crossSubjectHost(t)
			req := selfRevokeForms(t, tm)[form]
			ac := auth.AuthContext{"sub": "alice", "entitlements": selfServiceGrant, auth.ClaimScope: "openid entitlements"}

			rr := revokeWithContext(t, hh, ac, req)
			if rr.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: a scope-withheld host JWT self-revoked (body %q)", rr.Code, rr.Body.String())
			}
			if got := rr.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store: the shape of the mint's refusal", got)
			}
			if form == "token" {
				if _, err := tm.ValidateToken(t.Context(), req.Token, crossSubjectAud); err != nil {
					t.Fatalf("the refused revoke revoked the token: %v", err)
				}
			}
		})
	}
}

// A host JWT consented every family a PAT carries is not withheld.
func TestApitokenRevoke_FullyConsentedJWTRevokes(t *testing.T) {
	hh, tm := crossSubjectHost(t)
	ac := auth.AuthContext{"sub": "alice", "entitlements": selfServiceGrant, auth.ClaimScope: "openid roles entitlements email profile"}
	rr := revokeWithContext(t, hh, ac, selfRevokeForms(t, tm)["metadata"])
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", rr.Code, rr.Body.String())
	}
}
