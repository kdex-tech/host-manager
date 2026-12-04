/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

// Package chart_test renders the host-manager Helm chart and asserts on the
// produced manifests. It shells out to the repo-local helm binary (bin/helm)
// and stubs the valkey dependency subchart so rendering is hermetic (no
// network fetch of the real subchart required).
package chart_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot walks up from the test working directory until it finds go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not locate repo root (go.mod)")
		}
		dir = parent
	}
}

// renderChart copies the chart into a temp dir, stubs the valkey dependency so
// the parent renders without a network fetch, runs `helm template` with the
// given --set overrides, and returns the rendered YAML.
func renderChart(t *testing.T, sets ...string) string {
	t.Helper()
	root := repoRoot(t)
	helmBin := filepath.Join(root, "bin", "helm")
	if _, err := os.Stat(helmBin); err != nil {
		t.Skipf("helm binary not found at %s (run `make helm`): %v", helmBin, err)
	}

	tmp := t.TempDir()
	dst := filepath.Join(tmp, "chart")
	if out, err := exec.Command("cp", "-r", filepath.Join(root, "chart"), dst).CombinedOutput(); err != nil {
		t.Fatalf("copy chart: %v\n%s", err, out)
	}

	// Stub the valkey dependency: helm template requires the dependency to be
	// present in charts/, but the wait-on-valkey init container under test
	// lives in the PARENT chart, gated on .Values.valkey.enabled. A Chart.yaml
	// alone is a valid (empty) chart and satisfies the presence check.
	stub := filepath.Join(dst, "charts", "valkey")
	// A real dependency archive left in charts/ by `make lint` (helm
	// dependency build) would render the subchart's own Deployment ahead of
	// the parent's and break docOfKind-based assertions: drop it so the stub
	// below is the only valkey.
	if archives, _ := filepath.Glob(filepath.Join(dst, "charts", "*.tgz")); len(archives) > 0 {
		for _, a := range archives {
			if err := os.Remove(a); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.MkdirAll(stub, 0o755); err != nil {
		t.Fatal(err)
	}
	stubChart := "apiVersion: v2\nname: valkey\nversion: 0.9.3\n"
	if err := os.WriteFile(filepath.Join(stub, "Chart.yaml"), []byte(stubChart), 0o644); err != nil {
		t.Fatal(err)
	}
	// Drop the lock so helm doesn't try to reconcile the stub against the
	// pinned digest.
	_ = os.Remove(filepath.Join(dst, "Chart.lock"))

	args := []string{"template", "t", dst}
	for _, s := range sets {
		args = append(args, "--set", s)
	}
	cmd := exec.Command(helmBin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helm template failed: %v\n%s", err, out)
	}
	return string(out)
}

// waitOnValkeyImage extracts the image of the wait-on-valkey init container
// from rendered chart YAML.
func waitOnValkeyImage(t *testing.T, manifests string) string {
	t.Helper()
	lines := strings.Split(manifests, "\n")
	for i, line := range lines {
		if strings.Contains(line, "name: wait-on-valkey") {
			// Scan a small window around the container entry for its image.
			lo := i - 8
			if lo < 0 {
				lo = 0
			}
			hi := i + 8
			if hi > len(lines) {
				hi = len(lines)
			}
			for _, l := range lines[lo:hi] {
				l = strings.TrimSpace(l)
				if strings.HasPrefix(l, "image:") {
					return strings.TrimSpace(strings.TrimPrefix(l, "image:"))
				}
			}
		}
	}
	t.Fatalf("wait-on-valkey init container image not found in rendered manifests:\n%s", manifests)
	return ""
}

// TestWaitOnValkeyImage_DefaultIsMultiArch pins #107/#108: the default
// wait-on-valkey init image must NOT be the amd64-broken cli-tools:0.3.9, and
// must come from a configurable value.
func TestWaitOnValkeyImage_DefaultIsMultiArch(t *testing.T) {
	img := waitOnValkeyImage(t, renderChart(t))

	if strings.Contains(img, "cli-tools:0.3.9") {
		t.Fatalf("default wait-on-valkey image is the arm64-broken cli-tools:0.3.9 (#107); got %q", img)
	}
	// Assert the rendered default against values.yaml rather than a fourth
	// hardcoded copy. The version already lives in values.yaml AND as the
	// template's `default` fallback; a literal here made three places to bump
	// in lockstep, and this test would have been the one to notice last.
	want := waitImageFromValues(t)
	if img != want {
		t.Fatalf("default wait-on-valkey image = %q, want %q (from chart/values.yaml)", img, want)
	}
}

// waitImageFromValues reads valkey.waitImage straight out of chart/values.yaml,
// so the test tracks the chart instead of duplicating it.
func waitImageFromValues(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("values.yaml")
	if err != nil {
		t.Fatalf("read values.yaml: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "waitImage:") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, "waitImage:"))
		}
	}
	t.Fatal("valkey.waitImage not found in chart/values.yaml")
	return ""
}

// TestWaitOnValkeyImage_Overridable pins #108: operators must be able to point
// the init container at a known-good image via a chart value.
func TestWaitOnValkeyImage_Overridable(t *testing.T) {
	const custom = "ghcr.io/kdex-tech/cli-tools:0.3.99"
	img := waitOnValkeyImage(t, renderChart(t, "valkey.waitImage="+custom))
	if img != custom {
		t.Fatalf("overridden wait-on-valkey image = %q, want %q", img, custom)
	}
}

// TestServerTimeoutArgs pins that chart server.* values reach the binary's
// --server-* flags (kdex-tech/host-manager#167). The zero case matters most:
// an operator disabling the write deadline must produce an explicit
// `--server-write-timeout=0`, not an omitted flag that silently restores the
// 60s default.
func TestServerTimeoutArgs(t *testing.T) {
	manifests := renderChart(t,
		"server.readHeaderTimeout=5s",
		"server.readTimeout=30s",
		"server.writeTimeout=0",
		"server.idleTimeout=45s",
		"server.streamStallTimeout=0",
	)

	for _, want := range []string{
		"--server-read-header-timeout=5s",
		"--server-read-timeout=30s",
		"--server-write-timeout=0",
		"--server-idle-timeout=45s",
		// Quad-findings item 1: streamStallTimeout follows the same
		// no-per-field-`with`-guard pattern as its four siblings, so an
		// operator disabling the SSE stall window gets an explicit 0
		// rather than a dropped flag silently restoring the 5m default.
		"--server-stream-stall-timeout=0",
	} {
		if !strings.Contains(manifests, want) {
			t.Errorf("rendered manifests missing %q:\n%s", want, manifests)
		}
	}
}

// TestServerTimeoutArgs_Defaults pins that the shipped defaults render.
func TestServerTimeoutArgs_Defaults(t *testing.T) {
	manifests := renderChart(t)

	for _, want := range []string{
		"--server-read-header-timeout=10s",
		"--server-read-timeout=60s",
		"--server-write-timeout=60s",
		"--server-idle-timeout=120s",
		"--server-stream-stall-timeout=5m",
	} {
		if !strings.Contains(manifests, want) {
			t.Errorf("rendered manifests missing default %q:\n%s", want, manifests)
		}
	}
}

// TestRefreshGraceWindowArg pins that the chart value reaches the flag,
// including 0 (kdex-tech/host-manager#169).
func TestRefreshGraceWindowArg(t *testing.T) {
	if got := renderChart(t); !strings.Contains(got, "--refresh-grace-window=10s") {
		t.Errorf("default refresh grace window not rendered:\n%s", got)
	}
	if got := renderChart(t, "auth.refreshGraceWindow=0"); !strings.Contains(got, "--refresh-grace-window=0") {
		t.Errorf("refreshGraceWindow=0 must render explicitly, not be dropped:\n%s", got)
	}
}

// TestRolloutTimingArgs pins readinessTimeout and shutdownDrain: empty keeps
// the binary default (no flag), and a set value, "0s" included, reaches the
// flag.
func TestRolloutTimingArgs(t *testing.T) {
	got := renderChart(t)
	for _, flag := range []string{"--readiness-timeout", "--shutdown-drain"} {
		if strings.Contains(got, flag) {
			t.Errorf("empty value must not render %s:\n%s", flag, got)
		}
	}
	got = renderChart(t, "readinessTimeout=0s", "shutdownDrain=10s")
	for _, want := range []string{"--readiness-timeout=0s", "--shutdown-drain=10s"} {
		if !strings.Contains(got, want) {
			t.Errorf("rendered manifests missing %q:\n%s", want, got)
		}
	}
}

// splitDocs splits rendered helm output into its YAML documents.
func splitDocs(manifests string) []string {
	return strings.Split(manifests, "\n---\n")
}

// docOfKind returns the first rendered document whose kind is kind, or "".
func docOfKind(manifests, kind string) string {
	for _, d := range splitDocs(manifests) {
		if strings.Contains(d, "\nkind: "+kind+"\n") {
			return d
		}
	}
	return ""
}

// TestRender_NoClusterScopedRBAC pins D1: the chart never renders cluster-scoped
// RBAC; host-manager's permissions are a namespaced Role.
func TestRender_NoClusterScopedRBAC(t *testing.T) {
	out := renderChart(t)
	for _, kind := range []string{"ClusterRole", "ClusterRoleBinding"} {
		if strings.Contains(out, "kind: "+kind+"\n") {
			t.Errorf("chart renders cluster-scoped kind %s; want namespaced Role/RoleBinding only", kind)
		}
	}
}

// TestRender_RoleBindingNamesChartServiceAccount: the RoleBinding must bind the
// Role to the ServiceAccount the chart actually renders.
func TestRender_RoleBindingNamesChartServiceAccount(t *testing.T) {
	out := renderChart(t, "serviceAccount.name=custom")
	rb := docNamed(out, "RoleBinding", "t-host-manager")
	if rb == "" {
		t.Fatalf("no RoleBinding rendered:\n%s", out)
	}
	for _, want := range []string{"kind: Role\n", "name: t-host-manager\n", "name: custom\n"} {
		if !strings.Contains(rb, want) {
			t.Errorf("RoleBinding missing %q:\n%s", want, rb)
		}
	}
	if !strings.Contains(docNamed(out, "Role", "t-host-manager"), "name: t-host-manager\n") {
		t.Errorf("Role/t-host-manager not rendered")
	}
}

// TestRender_RoleOmitsClusterKinds: cluster-scoped kdexcluster* reads cannot be
// granted by a namespaced Role; nexus's cluster-reader ClusterRole provides them.
func TestRender_RoleOmitsClusterKinds(t *testing.T) {
	role := docNamed(renderChart(t), "Role", "t-host-manager")
	if role == "" {
		t.Fatal("no Role rendered")
	}
	if strings.Contains(role, "kdexcluster") {
		t.Errorf("Role mentions kdexcluster* resources:\n%s", role)
	}
}

// rulesOf returns the "rules:" section of a rendered Role, whitespace-trimmed
// per line, so assertions do not depend on indentation.
func rulesOf(t *testing.T, role string) []string {
	t.Helper()
	_, rules, ok := strings.Cut(role, "\nrules:\n")
	if !ok {
		t.Fatalf("no rules in:\n%s", role)
	}
	var lines []string
	for _, l := range strings.Split(rules, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return lines
}

// docNamed returns the rendered document of kind and metadata.name name.
func docNamed(manifests, kind, name string) string {
	for _, d := range splitDocs(manifests) {
		if strings.Contains(d, "\nkind: "+kind+"\n") && strings.Contains(d, "\n  name: "+name+"\n") {
			return d
		}
	}
	return ""
}

// TestRender_FunctionDeployerRBAC pins D3: the deployer Job and observer
// CronJob run as their own ServiceAccount, with exactly the rights the
// kdex-knative-deployer binary uses.
func TestRender_FunctionDeployerRBAC(t *testing.T) {
	out := renderChart(t)
	const name = "t-host-manager-function-deployer"

	if docNamed(out, "ServiceAccount", name) == "" {
		t.Errorf("ServiceAccount/%s not rendered", name)
	}

	role := docNamed(out, "Role", name)
	if role == "" {
		t.Fatalf("Role/%s not rendered", name)
	}
	got := strings.Join(rulesOf(t, role), " ")
	want := strings.Join([]string{
		"- apiGroups: - serving.knative.dev resources: - services verbs: - create - get - patch",
		"- apiGroups: - kdex.dev resources: - kdexfunctions verbs: - get - list",
		"- apiGroups: - kdex.dev resources: - kdexfunctions/status verbs: - patch",
		"- apiGroups: - kpack.io resources: - images verbs: - get - patch",
		"- apiGroups: - kpack.io resources: - builds verbs: - get",
		`- apiGroups: - "" resources: - pods verbs: - get`,
	}, " ")
	if got != want {
		t.Errorf("function-deployer rules\n got: %s\nwant: %s", got, want)
	}

	rb := docNamed(out, "RoleBinding", name)
	if rb == "" {
		t.Fatalf("RoleBinding/%s not rendered", name)
	}
	for _, w := range []string{"kind: Role\n", "name: " + name + "\n", "kind: ServiceAccount\n"} {
		if !strings.Contains(rb, w) {
			t.Errorf("RoleBinding missing %q:\n%s", w, rb)
		}
	}

	dep := docOfKind(out, "Deployment")
	if !strings.Contains(dep, "name: FUNCTION_DEPLOYER_SERVICE_ACCOUNT\n") ||
		!strings.Contains(dep, "value: "+name+"\n") {
		t.Errorf("Deployment lacks FUNCTION_DEPLOYER_SERVICE_ACCOUNT=%s:\n%s", name, dep)
	}
}
