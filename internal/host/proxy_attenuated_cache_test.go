/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"testing"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
)

// The proxy's FAT cache keys on the projection, and kdx_attenuated is a
// projected claim, so an attenuated caller and a normal one of the same
// subject and grants never share a cached FAT, whichever comes first: the
// attenuated caller always gets the marked (unexchangeable) FAT, the normal
// one the unmarked FAT. The grant cache ignores the marker; this cache must
// not. #332 quad G7.
func TestProxyFATCache_AttenuatedAndNormalCallersNeverShareAFAT(t *testing.T) {
	context := func(attenuated bool) auth.AuthContext {
		ac := auth.AuthContext{
			"sub": "alice", auth.ClaimSubjectKind: "User", "entitlements": []any{"functions:read"},
		}
		if attenuated {
			ac.MarkAttenuated()
		}
		return ac
	}
	for name, attenuatedFirst := range map[string]bool{"normal first": false, "attenuated first": true} {
		t.Run(name, func(t *testing.T) {
			f := newAttenuationFixture(t, "false")
			order := []bool{false, true}
			if attenuatedFirst {
				order = []bool{true, false}
			}
			fats := map[bool]string{}
			for _, attenuated := range order {
				fats[attenuated] = f.call(t, context(attenuated), nil)
			}

			// The cache is live: the same caller again is a hit.
			assert.Equal(t, fats[false], f.call(t, context(false), nil), "a normal caller's FAT is cached")
			assert.Equal(t, fats[true], f.call(t, context(true), nil), "an attenuated caller's FAT is cached")

			assert.NotEqual(t, fats[false], fats[true])
			assert.Equal(t, true, decodeFAT(t, fats[true])[auth.ClaimAttenuated])
			assert.NotContains(t, decodeFAT(t, fats[false]), auth.ClaimAttenuated)
		})
	}
}
