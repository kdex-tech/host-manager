package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// A client's grants come from its KDexRoleBindings only; the backend Lookup
// is for users. A client_credentials mint that looked its client up blocked
// on itself when the Lookup backend was also that client (eum: its resolve
// needs the token being minted), until the Lookup timed out (0.40.4, #332).

// clientLookupAud is the function audience the client_credentials mints of
// these tests address.
const clientLookupAud = "https://host.example/db/v1"

// clientLookupGrant is the function grant the client's KDexRoleBindings give
// it.
const clientLookupGrant = "functions:/db/v1:read"

// lookupRecordingProvider answers membership with clientLookupGrant and
// records every subject its backend Lookup is asked for. onLookup, when set,
// answers the Lookup instead.
type lookupRecordingProvider struct {
	mu       sync.Mutex
	looked   []string
	onLookup func(subject string) (jwt.MapClaims, error)
}

func (p *lookupRecordingProvider) FindInternal(subject, _ string) (jwt.MapClaims, error) {
	return jwt.MapClaims{"sub": subject}, nil
}

func (p *lookupRecordingProvider) FindInternalRolesAndEntitlements(BindingSubject, *BindingNames) ([]string, []string, error) {
	return []string{"member"}, []string{clientLookupGrant}, nil
}

func (p *lookupRecordingProvider) ResolveClaimsWithError(subject string) (jwt.MapClaims, error) {
	p.mu.Lock()
	p.looked = append(p.looked, subject)
	onLookup := p.onLookup
	p.mu.Unlock()
	if onLookup != nil {
		return onLookup(subject)
	}
	return jwt.MapClaims{"groups": []any{"backend-group"}}, nil
}

func (p *lookupRecordingProvider) ResolveClaims(subject string) jwt.MapClaims {
	claims, _ := p.ResolveClaimsWithError(subject)
	return claims
}

// lookups is the subjects looked up since the last call.
func (p *lookupRecordingProvider) lookups() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	looked := p.looked
	p.looked = nil
	return looked
}

// A client_credentials+resource mint looks nothing up, and still signs the
// grants the client's KDexRoleBindings give it.
func TestLoginClientResource_TakesNoBackendLookup(t *testing.T) {
	p := &lookupRecordingProvider{}
	_, ex, _, _ := newKindsSiteExchanger(t, p)

	for _, scope := range []string{"", "roles entitlements"} {
		ts, err := ex.LoginClientResource(context.Background(), kindsClientID, "s3cret", scope,
			grantTarget(clientLookupAud, clientLookupGrant, nil))
		require.NoError(t, err, "scope %q", scope)
		assert.Empty(t, p.lookups(), "scope %q: a client's mint makes no backend Lookup", scope)
		claims := claimsOf(t, ts.AccessToken)
		assert.Contains(t, claims["entitlements"], clientLookupGrant, "scope %q: membership grants are signed", scope)
	}
}

// The reentrancy that broke 0.40.4: the host's Lookup backend is itself a
// client_credentials client whose Lookup handler needs its own token. When
// that token has expired, a host Lookup makes the backend mint; the mint must
// not wait on a Lookup the backend cannot answer until the mint is done.
func TestLoginClientResource_DoesNotWaitOnALookupBackendThatMints(t *testing.T) {
	const lookupTimeout = 5 * time.Second
	p := &lookupRecordingProvider{}
	_, ex, _, _ := newKindsSiteExchanger(t, p)

	// The backend's token cache: one mint in flight at a time, and a Lookup
	// arriving during it waits for it, up to the Lookup timeout.
	var mu sync.Mutex
	var minting chan struct{}
	p.onLookup = func(string) (jwt.MapClaims, error) {
		mu.Lock()
		if wait := minting; wait != nil {
			mu.Unlock()
			select {
			case <-wait:
				return jwt.MapClaims{}, nil
			case <-time.After(lookupTimeout):
				return nil, errors.New("lookup timed out")
			}
		}
		done := make(chan struct{})
		minting = done
		mu.Unlock()
		_, err := ex.LoginClientResource(context.Background(), kindsClientID, "s3cret", "",
			grantTarget(clientLookupAud, clientLookupGrant, nil))
		mu.Lock()
		minting = nil
		mu.Unlock()
		close(done)
		return jwt.MapClaims{}, err
	}

	type result struct {
		err     error
		elapsed time.Duration
	}
	out := make(chan result, 1)
	go func() {
		start := time.Now()
		_, err := ex.ResolveSubjectClaimsLive("alice") // the host's Lookup of a user
		out <- result{err, time.Since(start)}
	}()
	select {
	case r := <-out:
		require.NoError(t, r.err)
		assert.Less(t, r.elapsed, time.Second, "the backend's mint waited on its own Lookup")
	case <-time.After(3 * lookupTimeout):
		t.Fatal("the host's Lookup never returned")
	}
	assert.Equal(t, []string{"alice"}, p.lookups(), "only the user is looked up")
}

// The live grant resolve looks a Client up nowhere: its grants are its
// membership, still projected through the host claimMappings. A User is
// still looked up, once.
func TestResolveLiveGrants_ClientTakesNoBackendLookup(t *testing.T) {
	p := &lookupRecordingProvider{}
	_, ex, _, _ := newKindsSiteExchanger(t, p)
	ctx := context.Background()

	projections := 0
	project := func(c jwt.MapClaims) (jwt.MapClaims, error) {
		projections++
		return c, nil
	}

	t.Run("a Client", func(t *testing.T) {
		projections = 0
		ac := AuthContext{"sub": kindsClientID, ClaimSubjectKind: string(v1alpha1.SubjectKindClient)}
		bs := clientBindingSubject(kindsClientID)
		bs.Site = SiteSessionGrantRefresh
		backend, ok := ex.resolveLiveGrants(ctx, ac, bs, allGrants, project)
		require.True(t, ok)
		assert.Empty(t, p.lookups(), "a Client is not looked up")
		assert.Nil(t, backend)
		assert.Equal(t, 1, projections, "the projection still runs")
		ents, err := ac.GetEntitlements()
		require.NoError(t, err)
		assert.Contains(t, ents, clientLookupGrant)
		_, withheld := ac[sign.ClaimGrantsWithheld]
		assert.False(t, withheld)
	})

	t.Run("a User", func(t *testing.T) {
		projections = 0
		ac := AuthContext{"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser)}
		bs := BindingSubject{Key: "alice", Kind: v1alpha1.SubjectKindUser, Site: SiteSessionGrantRefresh}
		backend, ok := ex.resolveLiveGrants(ctx, ac, bs, allGrants, project)
		require.True(t, ok)
		assert.Equal(t, []string{"alice"}, p.lookups(), "a User is looked up once")
		assert.Equal(t, []any{"backend-group"}, backend["groups"])
		assert.Equal(t, 1, projections)
	})
}

// A token exchange whose verified subject is a Client looks nothing up; one
// whose subject is a User still does.
func TestExchangeSubjectToken_ClientTakesNoBackendLookup(t *testing.T) {
	p := &lookupRecordingProvider{}
	_, ex, _, cs := newKindsSiteExchanger(t, p)
	fatSigner, err := sign.NewSigner("https://fn-a.example", time.Hour, "test-iss", &cs, "test-kid", nil)
	require.NoError(t, err)
	exchange := func(t *testing.T, sub string, kind v1alpha1.SubjectKind) jwt.MapClaims {
		t.Helper()
		fat, err := fatSigner.Sign(jwt.MapClaims{"sub": sub, ClaimSubjectKind: string(kind)})
		require.NoError(t, err)
		ts, err := ex.ExchangeSubjectToken(fat, permitAll("https://fn-b.example"))
		require.NoError(t, err)
		return claimsOf(t, ts.AccessToken)
	}

	claims := exchange(t, kindsClientID, v1alpha1.SubjectKindClient)
	assert.Empty(t, p.lookups(), "a Client subject is not looked up")
	assert.Contains(t, claims["entitlements"], clientLookupGrant, "membership grants are signed")

	exchange(t, "alice", v1alpha1.SubjectKindUser)
	assert.Equal(t, []string{"alice"}, p.lookups(), "a User subject is looked up")
}
