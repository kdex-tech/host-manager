/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refreshSitesWithoutIDPClaims are the mints allowed to store a refresh
// record without IDPClaims, each with the reason its subject has no IdP claim
// set to carry. Every other createRefreshToken call site must set IDPClaims.
var refreshSitesWithoutIDPClaims = map[string]string{
	// A password login's subject comes from a credential store (subject
	// Secret, LDAP, an http lookup), never an upstream IdP: its rotation
	// re-resolves that store through subjectSigningContext.
	"LoginLocal": "credential-store subject, no IdP claims",
}

// TestCreateRefreshTokenSitesCarryIDPClaims is #311's structural guard. A
// refresh record that omits IDPClaims makes every rotation re-mint through
// mintTokensFromSubject with nil idpClaims: resolveBindingKey falls back to
// `sub`, an email-keyed KDexRoleBinding stops matching, and ClaimMappings lose
// the IdP's claims, silently and only from the first refresh on. The
// authorization-code mint shipped that way. This test reads the package's
// source and fails on any createRefreshToken call whose RefreshTokenClaims
// literal does not set IDPClaims, unless its enclosing function is listed in
// refreshSitesWithoutIDPClaims with a reason, so a new mint path has to decide.
func TestCreateRefreshTokenSitesCarryIDPClaims(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)

	fset := token.NewFileSet()
	var sites []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		require.NoError(t, err)
		f, err := parser.ParseFile(fset, file, src, 0)
		require.NoError(t, err)

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "createRefreshToken" {
					return true
				}
				pos := fset.Position(call.Pos())
				sites = append(sites, fn.Name.Name)
				require.Len(t, call.Args, 2, "%s: createRefreshToken(ctx, claims)", pos)
				lit, ok := call.Args[1].(*ast.CompositeLit)
				require.True(t, ok,
					"%s (%s): pass the RefreshTokenClaims as a literal so this guard can read it", pos, fn.Name.Name)

				if _, exempt := refreshSitesWithoutIDPClaims[fn.Name.Name]; exempt {
					return true
				}
				assert.True(t, setsField(lit, "IDPClaims"),
					"%s (%s): the refresh record must carry IDPClaims, or every rotation of this "+
						"session resolves roles on `sub` and drops the IdP claims (#311); if the subject "+
						"has no IdP claims, list the function in refreshSitesWithoutIDPClaims with why",
					pos, fn.Name.Name)
				return true
			})
		}
	}

	sort.Strings(sites)
	assert.Equal(t, []string{"ExchangeToken", "LoginLocal", "RedeemRefreshToken", "mintTokensFromCode"}, sites,
		"the createRefreshToken call sites changed: check the new one carries IDPClaims")
	for exempt := range refreshSitesWithoutIDPClaims {
		assert.Contains(t, sites, exempt, "a stale exemption: %s no longer creates a refresh token", exempt)
	}
}

func setsField(lit *ast.CompositeLit, field string) bool {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok && key.Name == field {
			return true
		}
	}
	return false
}
