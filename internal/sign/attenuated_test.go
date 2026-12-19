package sign_test

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The attenuation marker rides from the auth context into the FAT, and no
// claimMappings rule can forge it onto a full credential's FAT or strip it
// from an attenuated one's: the exchange's refusal of an attenuated FAT
// rests on it (#332).
func TestSigner_Project_AttenuationMarkerIsTheHosts(t *testing.T) {
	t.Run("carried into the projection", func(t *testing.T) {
		got, err := testSigner(t).Project(jwt.MapClaims{"sub": "alice", sign.ClaimAttenuated: true})
		require.NoError(t, err)
		assert.Equal(t, true, got[sign.ClaimAttenuated])
	})

	t.Run("a rule cannot strip it", func(t *testing.T) {
		for _, src := range []string{"false", "null", `""`} {
			s := testSignerWithMapper(t, []dmapper.MappingRule{{SourceExpression: src, TargetPropPath: sign.ClaimAttenuated}})
			got, err := s.Project(jwt.MapClaims{"sub": "alice", sign.ClaimAttenuated: true})
			require.NoError(t, err)
			assert.Equal(t, true, got[sign.ClaimAttenuated], "a rule writing %s must not clear it", src)
		}
	})

	t.Run("a rule cannot forge it", func(t *testing.T) {
		s := testSignerWithMapper(t, []dmapper.MappingRule{{SourceExpression: "true", TargetPropPath: sign.ClaimAttenuated}})
		got, err := s.Project(jwt.MapClaims{"sub": "alice"})
		require.NoError(t, err)
		assert.NotContains(t, got, sign.ClaimAttenuated)
	})
}
