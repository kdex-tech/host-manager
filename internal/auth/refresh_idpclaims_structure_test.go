/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// refreshSites is every createRefreshToken call site in the package, keyed
// by receiver and function. An empty value means the site must set IDPClaims
// to something other than a literal nil; a non-empty value is the reason the
// site's subject has no IdP claim set to carry, which exempts it. One entry
// is one call: a second call in the same function is a new site to decide.
var refreshSites = map[string]string{
	"(*Exchanger).ExchangeToken":      "",
	"(*Exchanger).RedeemRefreshToken": "",
	"(*Exchanger).mintTokensFromCode": "",
	// A password login's subject comes from a credential store (subject
	// Secret, LDAP, an http lookup), never an upstream IdP: its rotation
	// re-resolves that store through subjectSigningContext.
	"(*Exchanger).LoginLocal": "credential-store subject, no IdP claims",
}

// TestCreateRefreshTokenSitesCarryIDPClaims is #311's structural guard. A
// refresh record that omits IDPClaims makes every rotation re-mint through
// mintTokensFromSubject with nil idpClaims: resolveBindingKey falls back to
// `sub`, an email-keyed KDexRoleBinding stops matching, and ClaimMappings lose
// the IdP's claims, silently and only from the first refresh on. The
// authorization-code mint shipped that way. This test reads the package's
// source and fails on any createRefreshToken call whose RefreshTokenClaims
// literal does not set IDPClaims (or sets it to nil), unless refreshSites
// exempts that receiver and function with a reason, so a new mint path has
// to decide.
func TestCreateRefreshTokenSitesCarryIDPClaims(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	srcs := map[string][]byte{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		srcs[file], err = os.ReadFile(file)
		require.NoError(t, err)
	}

	sites, problems, err := checkRefreshSites(srcs, refreshSites)
	require.NoError(t, err)
	assert.Empty(t, problems)
	assert.Equal(t, slices.Sorted(maps.Keys(refreshSites)), sites,
		"the createRefreshToken call sites changed: decide each new one in refreshSites, drop stale ones")
}

// The guard must catch what it exists to catch: a site with no IDPClaims, a
// site with `IDPClaims: nil`, a non-literal argument, and a same-named
// function on another receiver (the exemption is by receiver and function).
func TestCheckRefreshSites_CatchesMutations(t *testing.T) {
	src := []byte(`package auth
func (e *Exchanger) ExchangeToken() { e.createRefreshToken(ctx, RefreshTokenClaims{Subject: "s"}) }
func (e *Exchanger) RedeemRefreshToken() { e.createRefreshToken(ctx, RefreshTokenClaims{IDPClaims: nil}) }
func (e *Exchanger) mintTokensFromCode() { e.createRefreshToken(ctx, RefreshTokenClaims{IDPClaims: idp}) }
func (e *Exchanger) LoginLocal() { e.createRefreshToken(ctx, RefreshTokenClaims{}) }
func (o *OAuth2) LoginLocal() { o.x.createRefreshToken(ctx, RefreshTokenClaims{}) }
func (e Exchanger) viaVar() { e.createRefreshToken(ctx, claims) }
`)
	sites, problems, err := checkRefreshSites(map[string][]byte{"mutant.go": src}, refreshSites)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"(*Exchanger).ExchangeToken", "(*Exchanger).LoginLocal", "(*Exchanger).RedeemRefreshToken",
		"(*Exchanger).mintTokensFromCode", "(*OAuth2).LoginLocal", "Exchanger.viaVar",
	}, sites)

	joined := strings.Join(problems, "\n")
	assert.Len(t, problems, 4, joined)
	assert.Contains(t, joined, "(*Exchanger).ExchangeToken): the refresh record must carry IDPClaims")
	assert.Contains(t, joined, "(*Exchanger).RedeemRefreshToken): IDPClaims is a literal nil")
	assert.Contains(t, joined, "(*OAuth2).LoginLocal): the refresh record must carry IDPClaims")
	assert.Contains(t, joined, "(Exchanger.viaVar): pass the RefreshTokenClaims as a literal")
}

// checkRefreshSites parses srcs and returns every createRefreshToken call
// site's receiver-and-function key (sorted, one per call) and a problem for
// each site that does not carry IDPClaims as sites requires.
func checkRefreshSites(srcs map[string][]byte, sites map[string]string) ([]string, []string, error) {
	fset := token.NewFileSet()
	var found, problems []string
	for _, file := range slices.Sorted(maps.Keys(srcs)) {
		f, err := parser.ParseFile(fset, file, srcs[file], 0)
		if err != nil {
			return nil, nil, err
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			key := funcKey(fn)
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "createRefreshToken" {
					return true
				}
				found = append(found, key)
				if problem := refreshSiteProblem(call, sites[key]); problem != "" {
					problems = append(problems, fmt.Sprintf("%s (%s): %s", fset.Position(call.Pos()), key, problem))
				}
				return true
			})
		}
	}
	slices.Sort(found)
	return found, problems, nil
}

// refreshSiteProblem is what is wrong with one createRefreshToken call, or ""
// when nothing is. exemption is the site's refreshSites reason.
func refreshSiteProblem(call *ast.CallExpr, exemption string) string {
	if len(call.Args) != 2 {
		return "call createRefreshToken(ctx, claims)"
	}
	lit, ok := call.Args[1].(*ast.CompositeLit)
	if !ok {
		return "pass the RefreshTokenClaims as a literal so this guard can read it"
	}
	if exemption != "" {
		return ""
	}
	value, set := fieldValue(lit, "IDPClaims")
	if !set {
		return "the refresh record must carry IDPClaims, or every rotation of this session resolves roles on " +
			"`sub` and drops the IdP claims (#311); if the subject has no IdP claims, exempt the site in " +
			"refreshSites with why"
	}
	if ident, ok := value.(*ast.Ident); ok && ident.Name == "nil" {
		return "IDPClaims is a literal nil, which carries nothing (#311)"
	}
	return ""
}

// funcKey names a function as refreshSites does: "(*Recv).Name",
// "Recv.Name", or "Name" for a plain function.
func funcKey(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	switch recv := fn.Recv.List[0].Type.(type) {
	case *ast.StarExpr:
		if ident, ok := recv.X.(*ast.Ident); ok {
			return "(*" + ident.Name + ")." + fn.Name.Name
		}
	case *ast.Ident:
		return recv.Name + "." + fn.Name.Name
	}
	return "?." + fn.Name.Name
}

// fieldValue returns the value a keyed composite literal gives field.
func fieldValue(lit *ast.CompositeLit, field string) (ast.Expr, bool) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if key, ok := kv.Key.(*ast.Ident); ok && key.Name == field {
			return kv.Value, true
		}
	}
	return nil, false
}
