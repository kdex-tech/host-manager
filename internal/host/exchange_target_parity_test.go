/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"context"
	"testing"

	"github.com/go-logr/logr"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// functionGrantPermits and the proxy gate reach the same verdict on the same
// caller: entitlements a claimMappings rule derives (the CEL mapper's []any
// output, read by the gate from the context and by the mint as strings) and,
// for a caller holding none, the anonymous entitlements. These are where
// the mint's re-derivation of the gate's input could drift. #332 quad G7.
func TestFunctionGrantPermits_AgreesWithTheGateOnMappedAndAnonymousEntitlements(t *testing.T) {
	const basePath = "/v1/internal"
	mapped := func(expr string) *dmapper.Mapper {
		m, err := dmapper.NewMapper([]dmapper.MappingRule{{SourceExpression: expr, TargetPropPath: "entitlements"}})
		require.NoError(t, err)
		return m
	}
	for _, tc := range []struct {
		name      string
		mapper    *dmapper.Mapper
		anonymous []string
		want      bool
	}{
		{"a mapped grant for the function", mapped(`["functions:` + basePath + `:read"]`), nil, true},
		{"a mapped wildcard grant", mapped(`["functions:*:all"]`), nil, true},
		{"a mapped grant for another function", mapped(`["functions:/v1/other:read"]`), nil, false},
		{"a mapped grant beside the anonymous ones", mapped(`["pages:docs:read"]`), []string{"functions:" + basePath + ":read"}, false},
		{"no grants: the anonymous ones", nil, []string{"functions:" + basePath + ":read"}, true},
		{"no grants, no anonymous ones", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checker := auth.NewAuthorizationChecker(tc.anonymous, logr.Discard())
			ac := auth.AuthContext{"sub": "alice"}
			auth.EnrichAuthContext(ac, tc.mapper)

			// The gate: the enriched context, parsed off the request.
			gate, err := verifyFunctionAccess(checker, basePath,
				checker.GetParsedEntitlements(auth.SetAuthContext(context.Background(), ac)), checker.ParseRequirements(nil))
			require.NoError(t, err)

			// The mint: the same claims, read as the signed token's strings.
			ents, err := ac.GetEntitlements()
			if tc.mapper == nil {
				ents, err = nil, nil
			}
			require.NoError(t, err)
			mint, err := functionGrantPermits(checkerNow(checker), basePath)(ents)
			require.NoError(t, err)

			assert.Equal(t, tc.want, gate, "gate")
			assert.Equal(t, gate, mint, "the mint agrees with the gate")
		})
	}
}
