/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// ownStatusWritesKept bounds how many of its own status writes the
// KDexInternalHost reconciler remembers. See ownStatusWrites.
const ownStatusWritesKept = 16

// ownStatusWriteInterval is the least time between two status writes this
// process makes to one host. See updateStatus.
const ownStatusWriteInterval = time.Second

// ownStatusWrites remembers the resourceVersions that this process's
// KDexInternalHost status writes returned, so the For(KIH) predicate can tell
// them from a status write by anyone else, and when it last wrote each host,
// so updateStatus can space its writes out. See internalHostWakePredicate.
//
// It keeps the last few, not only the last one: the informer delivers each
// write as its own update event, but the reconciler can write again (woken by
// another watch) before the event for its previous write is delivered. With
// only the last resourceVersion kept, that earlier event would look foreign
// and cost one extra, no-op reconcile. A relist can coalesce events, so an
// event's new resourceVersion may skip past one of ours; that is fine, since
// whatever it lands on is then judged on its own. resourceVersions are etcd
// revisions, unique across objects, so one record serves every host. A ring
// of ownStatusWritesKept is far more than the writes in flight at once, and
// keeps the memory constant.
type ownStatusWrites struct {
	mu   sync.Mutex
	rvs  [ownStatusWritesKept]string
	next int
	// last is when this process last wrote each host's status. A process
	// serves one focal host, so it stays tiny.
	last map[types.NamespacedName]time.Time
}

func (w *ownStatusWrites) record(rv string) {
	if rv == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rvs[w.next] = rv
	w.next = (w.next + 1) % ownStatusWritesKept
}

func (w *ownStatusWrites) contains(rv string) bool {
	if rv == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, own := range w.rvs {
		if own == rv {
			return true
		}
	}
	return false
}

// wrote records that this process wrote host's status at t.
func (w *ownStatusWrites) wrote(host types.NamespacedName, t time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last == nil {
		w.last = make(map[types.NamespacedName]time.Time)
	}
	w.last[host] = t
}

// wait reports how long until this process may write host's status again: 0
// once ownStatusWriteInterval has passed since its last write there.
func (w *ownStatusWrites) wait(host types.NamespacedName, now time.Time) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	last, ok := w.last[host]
	if !ok {
		return 0
	}
	return max(ownStatusWriteInterval-now.Sub(last), 0)
}

// updateStatus writes the host's status and records the resourceVersion the
// write returned as this process's own, so its watch event does not wake the
// reconcile (#34). See internalHostWakePredicate.
//
// It writes a host at most once per ownStatusWriteInterval. A foreign status
// write wakes the reconcile (#323), so two replicas that compute different
// statuses wake each other on every write; the workqueue rate-limits only
// failures, so nothing else bounds that loop, and it can outlive a roll (a
// later roll, or replicas > 1). Within the interval the write is skipped and
// the remaining wait returned, for the caller to requeue after: the loop is
// at most one write a second per replica, and the latest status still lands.
// Only this process's own writes open the window. The caller writes only a
// changed status, so a skipped write is always a differing one.
func (r *KDexInternalHostReconciler) updateStatus(ctx context.Context, internalHost *kdexv1alpha1.KDexInternalHost) (time.Duration, error) {
	key := client.ObjectKeyFromObject(internalHost)
	if wait := r.ownStatusWrites.wait(key, r.clock()); wait > 0 {
		return wait, nil
	}
	if err := r.Status().Update(ctx, internalHost); err != nil {
		return 0, err
	}
	r.ownStatusWrites.record(internalHost.ResourceVersion)
	r.ownStatusWrites.wrote(key, r.clock())
	return 0, nil
}

func (r *KDexInternalHostReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// internalHostWakePredicate filters the For(KIH) watch. An update wakes the
// reconcile when the generation changed (a spec edit), or when the status
// changed in a write this process did not make.
//
// GenerationChangedPredicate alone kept the reconciler's own Status().Update
// from requeueing it (#34), but it also hid every other writer's status
// change. LeaderElection is off (#290), so during a rolling update the old
// and new pods both reconcile the host. On the v0.38.0 roll the outgoing pod
// wrote a stale PackagesReady=False/Ready=False; the new pod had computed
// Ready, but skipped its write because its cached snapshot predated the
// stale one and so looked unchanged; then the old pod stopped and nothing
// woke the host again. Waking on a foreign status write makes the reconcile
// recompute, and its write lands because the cache now holds the stale
// status. See kdex-tech/host-manager#323.
//
// Its own writes stay silent: the resourceVersion each successful write
// returns is recorded (updateStatus) and an event carrying it is ignored. The
// event can race ahead of the record, since the watch and the update response
// travel separately; then the reconcile runs once more, computes the same
// status, writes nothing and so raises no further event. Two replicas that
// compute the SAME status never loop either: neither writes. Two that compute
// DIFFERENT statuses wake each other on every write for as long as both are
// alive, which is not bounded by a roll's overlap (a later roll, or
// replicas > 1); updateStatus damps that to one write a second per replica.
// A metadata-only change (an annotation) wakes nothing, as before.
func (r *KDexInternalHostReconciler) internalHostWakePredicate() predicate.Predicate {
	generationChanged := predicate.GenerationChangedPredicate{}
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if generationChanged.Update(e) {
				return true
			}
			oldHost, okOld := e.ObjectOld.(*kdexv1alpha1.KDexInternalHost)
			newHost, okNew := e.ObjectNew.(*kdexv1alpha1.KDexInternalHost)
			if !okOld || !okNew {
				return false
			}
			if objectStatusEqual(&oldHost.Status, &newHost.Status) {
				return false
			}
			return !r.ownStatusWrites.contains(newHost.ResourceVersion)
		},
	}
}
