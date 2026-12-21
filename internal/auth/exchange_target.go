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
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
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
//
// ClaimMapper is the mapper the proxy signs that function's FAT through, and
// gates its callers on: the host's claimMappings, then the function's own.
// The mint projects through it, so the grant it checks and the claims it
// signs are the ones the proxy would. Nil means the host's mapper alone
// (Config.ClaimMapper).
//
// Internal marks a spec.Internal function. The host does not route one, so
// token exchange never targets it (#332); client_credentials does, bounded
// by each client's AllowedResources, as internal functions are what direct
// service-to-service callers reach.
//
// ExchangeFrom is the target function's spec.tokenExchange.from, resolved by
// the host to the FAT audiences of the functions it names: the sources whose
// FATs token exchange may trade for a token to this target. Nil (no
// tokenExchange) admits any source; non-nil admits only the audiences it
// holds, so an empty one admits none. It governs token exchange only, never
// client_credentials (#334 item 6).
type ExchangeTarget struct {
	Audience     string
	Permits      func(entitlements []string) (bool, error)
	ClaimMapper  *dmapper.Mapper
	Internal     bool
	ExchangeFrom []string
}

// admitsExchangeFrom reports whether target admits a token exchange whose
// subject_token is addressed to sourceAud (the calling function's FAT
// audience). See ExchangeTarget.ExchangeFrom.
func (target ExchangeTarget) admitsExchangeFrom(sourceAud string) bool {
	if target.ExchangeFrom == nil {
		return true
	}
	return sourceAud != "" && slices.Contains(target.ExchangeFrom, sourceAud)
}

// ErrTargetNotPermitted refuses a mint whose entitlements do not pass the
// target's grant. The token endpoint answers it with the status and body it
// gives a resource it does not know (or, for client_credentials, one the
// client may not name), so the response does not reveal that the function
// exists; the timing is not hidden. See kdex-tech/host-manager#332.
var ErrTargetNotPermitted = errors.New("resource not permitted")

// unknownResourceDescription and resourceNotPermittedDescription are the
// invalid_target descriptions of the token-exchange and the
// client_credentials grants. Each answers both an unknown resource and a
// known one whose function grant the caller lacks (ErrTargetNotPermitted),
// with the same status and body (#332).
const (
	unknownResourceDescription      = "unknown resource"
	resourceNotPermittedDescription = "requested resource is not permitted for this client"
)

// FunctionAccessTokenTTL is the longest a function-audience token lives:
// every FAT the host's proxy mints, and every token exchange or
// client_credentials mint for a function resource, lives FunctionTokenTTL,
// this capped by the host's TokenTTL (#332).
const FunctionAccessTokenTTL = 5 * time.Minute

// FunctionTokenTTL is the lifetime of a function-audience token minted here:
// FunctionAccessTokenTTL, or the host's TokenTTL where that is shorter.
func (e *Exchanger) FunctionTokenTTL() time.Duration {
	return FunctionTokenTTL(e.config.TokenTTL)
}

// FunctionTokenTTL is the lifetime of every function-audience token on a
// host whose TokenTTL is tokenTTL: FunctionAccessTokenTTL, or tokenTTL where
// that is shorter (and set). The proxy's FAT and the token endpoint's
// function-audience mints all take it from here, so no path hands a
// function a longer-lived token than another (#332).
func FunctionTokenTTL(tokenTTL time.Duration) time.Duration {
	if tokenTTL > 0 && tokenTTL < FunctionAccessTokenTTL {
		return tokenTTL
	}
	return FunctionAccessTokenTTL
}

// signForTarget signs signingContext for target, addressed to its audience
// through target's mapper (the host's and the function's claimMappings, as
// the proxy's FAT for that function), and only if the entitlements the
// signed token would carry pass target.Permits: the grant is checked on the
// projection, the very claims the target function will read. A failed check
// is ErrTargetNotPermitted; a check that could not run, or a signer fault, is
// ErrServerError.
//
// The token lives FunctionTokenTTL, and never past notAfter when that is set:
// a token exchange passes its subject_token's exp, so an exchanged token
// never outlives its source and a chain of exchanges cannot extend a
// credential (#332). A cap at or before now is refused as an expired
// subject_token. The returned lifetime is the signed exp - iat, for
// expires_in.
func (e *Exchanger) signForTarget(signingContext jwt.MapClaims, target ExchangeTarget, notAfter time.Time) (string, time.Duration, error) {
	now := time.Now()
	iat := now.Unix()
	exp := now.Add(e.FunctionTokenTTL()).Unix()
	if !notAfter.IsZero() {
		exp = min(exp, notAfter.Unix())
	}
	if exp <= iat {
		return "", 0, fmt.Errorf("invalid subject_token: it expires at %d, no later than now", exp)
	}
	mapper := e.config.ClaimMapper
	if target.ClaimMapper != nil {
		mapper = target.ClaimMapper
	}
	signer, err := sign.NewSigner(
		target.Audience,
		e.FunctionTokenTTL(),
		e.config.Issuer,
		&e.config.ActivePair.Private,
		e.config.ActivePair.KeyId,
		mapper,
	)
	if err != nil {
		return "", 0, fmt.Errorf("%w: failed to build signer for %s: %v", ErrServerError, target.Audience, err)
	}
	projected, err := signer.Project(signingContext)
	if err != nil {
		return "", 0, fmt.Errorf("%w: failed to project token for %s: %v", ErrServerError, target.Audience, err)
	}
	if err := permitTarget(projected, target); err != nil {
		return "", 0, err
	}
	// The projection has the last word on iat and exp (SignProjected), and
	// neither is a claim Project carries or a rule may write (both are
	// reserved), so these are the token's.
	projected["iat"] = iat
	projected["exp"] = exp
	token, err := signer.SignProjected(projected)
	if err != nil {
		return "", 0, fmt.Errorf("%w: failed to sign token for %s: %v", ErrServerError, target.Audience, err)
	}
	return token, time.Duration(exp-iat) * time.Second, nil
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
