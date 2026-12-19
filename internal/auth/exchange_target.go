/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
)

// ExchangeTarget is the host's answer for a `resource` a token-exchange or
// client_credentials request names: the audience a token minted for it is
// addressed to, and Permits, which reports whether that token's entitlements
// pass the target function's own grant (functions:<basePath>), the
// function-level check the host's proxy runs on every request to it. The
// host supplies both, so the auth package never sees a KDexFunction. A nil
// Permits refuses every mint: a target the host cannot check is no target.
// See kdex-tech/host-manager#332.
type ExchangeTarget struct {
	Audience string
	Permits  func(entitlements []string) (bool, error)
}

// ErrTargetNotPermitted refuses a mint whose entitlements do not pass the
// target's grant. The token endpoint answers it exactly as it answers a
// resource it does not know, so a refusal never reveals that the function
// exists. See kdex-tech/host-manager#332.
var ErrTargetNotPermitted = errors.New("resource not permitted")

// FunctionAccessTokenTTL is the lifetime of a function-audience token: every
// FAT the host's proxy mints, and every token exchange or client_credentials
// mint for a function resource (FunctionTokenTTL), so no path hands a
// function a longer-lived token than the proxy does (#332).
const FunctionAccessTokenTTL = 5 * time.Minute

// FunctionTokenTTL is the lifetime of a function-audience token minted here:
// FunctionAccessTokenTTL, or the host's TokenTTL where that is shorter.
func (e *Exchanger) FunctionTokenTTL() time.Duration {
	if ttl := e.config.TokenTTL; ttl > 0 && ttl < FunctionAccessTokenTTL {
		return ttl
	}
	return FunctionAccessTokenTTL
}

// signForTarget signs signingContext for target, addressed to its audience
// through the host ClaimMappings mapper, for FunctionTokenTTL, and only if
// the entitlements the signed token would carry pass target.Permits: the
// grant is checked on the projection, the very claims the target function
// will read. A failed check is ErrTargetNotPermitted; a check that could not
// run, or a signer fault, is ErrServerError.
func (e *Exchanger) signForTarget(signingContext jwt.MapClaims, target ExchangeTarget) (string, error) {
	signer, err := sign.NewSigner(
		target.Audience,
		e.FunctionTokenTTL(),
		e.config.Issuer,
		&e.config.ActivePair.Private,
		e.config.ActivePair.KeyId,
		e.config.ClaimMapper,
	)
	if err != nil {
		return "", fmt.Errorf("%w: failed to build signer for %s: %v", ErrServerError, target.Audience, err)
	}
	projected, err := signer.Project(signingContext)
	if err != nil {
		return "", fmt.Errorf("%w: failed to project token for %s: %v", ErrServerError, target.Audience, err)
	}
	if err := permitTarget(projected, target); err != nil {
		return "", err
	}
	token, err := signer.SignProjected(projected)
	if err != nil {
		return "", fmt.Errorf("%w: failed to sign token for %s: %v", ErrServerError, target.Audience, err)
	}
	return token, nil
}

// permitTarget applies target's grant to the entitlements of projected, the
// claims about to be signed. No predicate, or entitlements that do not parse,
// refuse; a predicate that could not run is a server fault, as the proxy
// answers a grant check that failed to run.
func permitTarget(projected jwt.MapClaims, target ExchangeTarget) error {
	if target.Permits == nil {
		return ErrTargetNotPermitted
	}
	ents, err := AuthContext(projected).GetEntitlements()
	if err != nil {
		return ErrTargetNotPermitted
	}
	ok, err := target.Permits(ents)
	if err != nil {
		return fmt.Errorf("%w: grant check for %s failed: %v", ErrServerError, target.Audience, err)
	}
	if !ok {
		return ErrTargetNotPermitted
	}
	return nil
}
