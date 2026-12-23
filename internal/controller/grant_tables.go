package controller

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/kdex-tech/dmapper"
	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/auth"
)

// grantTables is the role and binding content a role provider compiled at
// reconcile: what every live grant resolve reads. auth.NewRoleProvider's
// provider implements it.
type grantTables interface {
	RolesDigest() string
	BindingsDigest() string
}

// grantInputsDigest identifies every input a live grant resolve reads that
// the grant cache key does not: the role and binding tables, the lookup
// Secrets wired into the role provider, and the host's effective
// claimMappings. The cache key (auth.grantCacheKey) holds only the
// generation and the credential's own claims, so a change to any of these
// must bump the generation instead (#319).
//
// A lookup Secret counts by namespace, name and resourceVersion, in name
// order: any write to it, or a source added, removed or renamed, moves the
// digest. That over-bumps on a write that changes nothing a resolve reads,
// which is harmless, and keeps no hash of credential material. The
// claimMappings count by content, in order, since rule order changes what
// they produce.
func grantInputsDigest(t grantTables, lookupSources []corev1.Secret, claimMappings []dmapper.MappingRule) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}

	field(t.RolesDigest())
	field(t.BindingsDigest())

	sources := slices.Clone(lookupSources)
	slices.SortFunc(sources, func(a, b corev1.Secret) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	field("lookups")
	field(strconv.Itoa(len(sources)))
	for _, s := range sources {
		field(s.Namespace)
		field(s.Name)
		field(s.ResourceVersion)
	}

	// MappingRule is plain data; json.Marshal of it cannot fail.
	rules, _ := json.Marshal(claimMappings)
	field("claimMappings")
	field(string(rules))

	return hex.EncodeToString(h.Sum(nil)[:16])
}

// effectiveClaimMappings are the claimMappings the host's signer projects
// every resolve through: the host's own, then each applied extension's
// (EffectiveAuth). None when the host has no auth.
func effectiveClaimMappings(spec *kdexv1alpha1.KDexInternalHostSpec) []dmapper.MappingRule {
	if a := spec.EffectiveAuth(); a != nil {
		return a.ClaimMappings
	}
	return nil
}

// bumpGrantGeneration bumps through r.grantBump when a test set one.
func (r *KDexInternalHostReconciler) bumpGrantGeneration(ctx context.Context, ex *auth.Exchanger) error {
	if r.grantBump != nil {
		return r.grantBump(ctx, ex)
	}
	return ex.TryBumpGrantGeneration(ctx)
}

// grantTablesDigest remembers the grant-input digest (grantInputsDigest)
// the last host swap in this process installed and bumped for, so the
// reconcile bumps the grant generation only when a grant input moved. A
// resync, or a reconcile woken by anything else, sees the same digest and
// costs no bump.
type grantTablesDigest struct {
	mu    sync.Mutex
	last  string
	built bool
}

// moved reports whether digest differs from the last committed one. Before
// the first commit in this process it reports false: there is nothing to
// compare against, and a bump on every restart would make every replica's
// cached grants re-resolve at once, fleet-wide. Grants cached before the
// restart were resolved by the previous process's inputs and expire within
// the grant TTL, as before #319.
func (d *grantTablesDigest) moved(digest string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.built && digest != d.last
}

// commit records digest as installed. The reconcile commits a digest that
// moved only once its bump succeeded, so a failed bump is retried by the
// next reconcile.
func (d *grantTablesDigest) commit(digest string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last = digest
	d.built = true
}
