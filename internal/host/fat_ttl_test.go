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
	"time"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
)

// The proxy's FAT lives auth.FunctionTokenTTL, the one lifetime of every
// function-audience token: unchanged at 5 minutes for the default TokenTTL
// (1h), the TokenTTL where that is shorter. Its cache entry always expires
// before the token does. #332 quad G6.
func TestFATLifetime_IsTheFunctionTokenTTL(t *testing.T) {
	for _, tc := range []struct {
		tokenTTL, fat, cached time.Duration
	}{
		{time.Hour, 5 * time.Minute, 5*time.Minute - 30*time.Second}, // the default
		{0, 5 * time.Minute, 5*time.Minute - 30*time.Second},
		{2 * time.Minute, 2 * time.Minute, 90 * time.Second},
		{40 * time.Second, 40 * time.Second, 20 * time.Second},
	} {
		fat := auth.FunctionTokenTTL(tc.tokenTTL)
		assert.Equal(t, tc.fat, fat, "tokenTTL=%v", tc.tokenTTL)
		assert.Equal(t, tc.cached, fatCacheTTL(fat), "tokenTTL=%v", tc.tokenTTL)
		assert.Less(t, fatCacheTTL(fat), fat)
	}
}
