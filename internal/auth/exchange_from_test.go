package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// ExchangeTarget.ExchangeFrom is the target function's tokenExchange.from,
// resolved to source audiences by the host (#334 item 6): nil admits any
// source, non-nil admits only the audiences it lists, and none when empty.
// A source it does not admit is refused as the grant refusal is, and before
// the subject is resolved, so a refused exchange costs no Lookup.
func TestExchangeForSubject_ExchangeFrom(t *testing.T) {
	const sourceAud = "https://fn-a.example"
	cases := []struct {
		name    string
		from    []string
		refused bool
	}{
		{"nil admits any source", nil, false},
		{"empty admits none", []string{}, true},
		{"a listed source", []string{"https://fn-c.example", sourceAud}, false},
		{"an unlisted source", []string{"https://fn-c.example"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A fresh exchanger each, so no cached resolve hides a Lookup.
			p := &lookupRecordingProvider{}
			_, ex, _, cs := newKindsSiteExchanger(t, p)
			fatSigner, err := sign.NewSigner(sourceAud, time.Hour, "test-iss", &cs, "test-kid", nil)
			require.NoError(t, err)
			fat, err := fatSigner.Sign(jwt.MapClaims{"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser)})
			require.NoError(t, err)

			target := permitAll("https://fn-b.example")
			target.ExchangeFrom = tc.from
			_, err = ex.ExchangeSubjectToken(fat, target)
			looked := p.lookups()
			if !tc.refused {
				require.NoError(t, err)
				assert.Equal(t, []string{"alice"}, looked)
				return
			}
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrTargetNotPermitted), "refused as the grant refusal is: %v", err)
			assert.Contains(t, err.Error(), sourceAud, "the refusal names the source for the log")
			assert.Contains(t, err.Error(), "https://fn-b.example", "the refusal names the target for the log")
			assert.Empty(t, looked, "a refused source costs no Lookup")
		})
	}
}
