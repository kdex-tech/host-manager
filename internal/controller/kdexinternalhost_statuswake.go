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

	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
)

// ownStatusWritesKept bounds how many of its own status writes the
// KDexInternalHost reconciler remembers. See ownStatusWrites.
const ownStatusWritesKept = 16

// ownStatusWrites remembers the resourceVersions that this process's
// KDexInternalHost status writes returned, so the For(KIH) predicate can tell
// them from a status write by anyone else. See internalHostWakePredicate.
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

// updateStatus writes the host's status and records the resourceVersion the
// write returned as this process's own, so its watch event does not wake the
// reconcile (#34). See internalHostWakePredicate.
func (r *KDexInternalHostReconciler) updateStatus(ctx context.Context, internalHost *kdexv1alpha1.KDexInternalHost) error {
	if err := r.Status().Update(ctx, internalHost); err != nil {
		return err
	}
	r.ownStatusWrites.record(internalHost.ResourceVersion)
	return nil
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
// DIFFERENT statuses wake each other on every write, but only while both are
// alive, which is bounded by the roll's overlap; the survivor's write is
// last. A metadata-only change (an annotation) wakes nothing, as before.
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
