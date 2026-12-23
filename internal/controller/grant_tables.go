package controller

import "sync"

// grantTables is the role and binding content a role provider compiled at
// reconcile: what every live grant resolve reads. auth.NewRoleProvider's
// provider implements it.
type grantTables interface {
	RolesDigest() string
	BindingsDigest() string
}

// grantTablesDigest remembers the digest of the grant tables the last host
// swap in this process installed, so the reconcile bumps the grant
// generation only when a KDexRole or KDexRoleBinding change moved them
// (#319). A resync, or a reconcile woken by anything else, compiles the same
// tables and costs no bump.
type grantTablesDigest struct {
	mu    sync.Mutex
	last  string
	built bool
}

// changed records t's digest and reports whether it differs from the one
// recorded by the previous build. The first build in this process reports
// false: there is nothing to compare against, and a bump on every restart
// would make every replica's cached grants re-resolve at once, fleet-wide.
// Grants cached before the restart were resolved by the previous process's
// tables and expire within the grant TTL, as before #319.
func (d *grantTablesDigest) changed(t grantTables) bool {
	digest := t.RolesDigest() + "/" + t.BindingsDigest()
	d.mu.Lock()
	defer d.mu.Unlock()
	moved := d.built && digest != d.last
	d.last = digest
	d.built = true
	return moved
}
