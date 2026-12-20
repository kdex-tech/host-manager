/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"testing"

	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
)

// Every host marker is ignored by the grant cache key: a marker does not
// change which grants resolve. Taken from sign.HostMarkerClaims, so a new
// marker cannot be missed (#332 quad G5).
func TestGrantKeyIgnoredClaims_CoverEveryHostMarker(t *testing.T) {
	for _, marker := range sign.HostMarkerClaims() {
		assert.Contains(t, grantKeyIgnoredClaims, marker)
	}
}

// IsCapability reads kdx_cap alone; IsAttenuated is it or the host's mark.
func TestAuthContext_IsCapabilityAndIsAttenuated(t *testing.T) {
	capability := AuthContext{CapUsesClaim: true}
	marked := AuthContext{}
	marked.MarkAttenuated()
	plain := AuthContext{}

	assert.True(t, capability.IsCapability())
	assert.True(t, capability.IsAttenuated())
	assert.False(t, marked.IsCapability())
	assert.True(t, marked.IsAttenuated())
	assert.False(t, plain.IsCapability())
	assert.False(t, plain.IsAttenuated())
}
