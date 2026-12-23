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
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/kdex-tech/host-manager/internal"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/host"
	"github.com/kdex-tech/host-manager/internal/keys"

	ko "github.com/kdex-tech/host-manager/internal/openapi"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"kdex.dev/crds/configuration"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// KDexInternalHostReconciler reconciles a KDexInternalHost object
type KDexInternalHostReconciler struct {
	client.Client
	Configuration       configuration.NexusConfiguration
	ControllerNamespace string
	// DeployerServiceAccount and HostManagerServiceAccount are the
	// ServiceAccounts a backend Deployment may not run as (see
	// reservedServiceAccount).
	DeployerServiceAccount    string
	FocalHost                 string
	HostHandler               *host.HostHandler
	HostManagerServiceAccount string
	Port                      int32
	RefreshGraceWindow        time.Duration
	RequeueDelay              time.Duration
	Scheme                    *runtime.Scheme
	ServiceName               string

	mu                 sync.RWMutex
	memoizedDeployment *appsv1.DeploymentSpec
	memoizedHTTPRoute  *gatewayv1.HTTPRouteSpec
	memoizedIngress    *networkingv1.IngressSpec
	memoizedService    *corev1.ServiceSpec

	// ownStatusWrites lets the For(KIH) predicate ignore this process's own
	// status writes but wake on anyone else's, and spaces those writes out.
	// See internalHostWakePredicate and updateStatus (#323).
	ownStatusWrites ownStatusWrites

	// statusWrites is the last status this reconciler wrote to each host;
	// see writeStatusIfChanged (#327).
	statusWrites lastStatusWrites[kdexv1alpha1.KDexObjectStatus]

	// conflicts counts each host's consecutive reconciles that ended on a
	// conflict; see transientRequeue (#327).
	conflicts conflictStreaks

	// packageWaits is when each host's wait for its package versions to
	// converge began; see packageConvergenceWaitLimit (#327).
	packageWaits waitStarts

	// warmup tracks this process's wait for the host handler to warm up
	// before the host first loads; see warmupRequeue (#325).
	warmup struct {
		mu    sync.Mutex
		since time.Time
	}

	// snifferDeprecation logs the Request Sniffer's deprecation once per
	// process; see requestSniffer (#335).
	snifferDeprecation sync.Once

	// grantTables is the grant-input digest the last host swap installed;
	// see grantTablesDigest (#319).
	grantTables grantTablesDigest

	// grantBump bumps the grant generation; nil means
	// (*auth.Exchanger).TryBumpGrantGeneration. Tests inject one.
	grantBump func(context.Context, *auth.Exchanger) error

	// now is the reconciler's clock; nil means time.Now. Tests inject one.
	now func() time.Time
}

// nolint:gocyclo
func (r *KDexInternalHostReconciler) Reconcile(ctx context.Context, req ctrl.Request) (res ctrl.Result, err error) {
	log := logf.FromContext(ctx)

	if req.Namespace != r.ControllerNamespace {
		log.V(4).Info("skipping reconcile", "namespace", req.Namespace, "controllerNamespace", r.ControllerNamespace)
		return ctrl.Result{}, nil
	}

	if req.Name != r.FocalHost {
		log.V(4).Info("skipping reconcile", "name", req.Name, "focalHost", r.FocalHost)
		return ctrl.Result{}, nil
	}

	var internalHost kdexv1alpha1.KDexInternalHost
	if err := r.Get(ctx, req.NamespacedName, &internalHost); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if internalHost.Status.Attributes == nil {
		internalHost.Status.Attributes = make(map[string]string)
	}

	// Snapshot the observed status so the deferred write can be made
	// conditional on an actual change.
	observedStatus := internalHost.Status.DeepCopy()

	// hostSet: this reconcile reached SetHost. SetHost takes a copy of the
	// status as it was then (Progressing), so the deferred publish below
	// hands the handler the status this reconcile settled on (#325).
	hostSet := false

	// transient: this reconcile ended on a transient state (a conflict
	// writing an owned object, or package versions still converging), so
	// the host keeps the status it had. See fail below and
	// kdex-tech/host-manager#327.
	transient := r.conflicts.transient(log, "KDexInternalHost", req.NamespacedName, r.clock())

	// Defer status update
	defer func() {
		transient.settle(err)
		if transient.keepStatus {
			// The host keeps the status as read, ObservedGeneration
			// included: this pass did not reconcile the current
			// generation, and a streak of conflicts that never lets it
			// escalates (see transientRequeue.onConflict). The handler
			// took a Progressing copy at SetHost, if this pass got that
			// far: give it the kept status, which readiness and the
			// checksum key off (#325, #327).
			if hostSet {
				r.HostHandler.SetStatus(observedStatus)
			}
			log.V(2).Info("transient state; keeping the status as read", "res", res)
			return
		}
		internalHost.Status.ObservedGeneration = internalHost.Generation
		if hostSet {
			r.HostHandler.SetStatus(&internalHost.Status)
		}
		logDegradedTransition(log, observedStatus.Conditions, internalHost.Status.Conditions)
		// Only write status when it actually changed: every InternalHost RV
		// bump fans out to all controllers watching it (the focal host
		// reconciles ~every 5 min from nexus-manager's resync). See
		// kdex-tech/host-manager#102, and writeStatusIfChanged for why a
		// read that predates this process's own last write is not trusted
		// to say so (#327). updateStatus damps the writes (#323).
		writeStatusIfChanged(ctx, &r.statusWrites, &internalHost, observedStatus, &internalHost.Status, objectStatusEqual, r.clock(),
			func() (time.Duration, error) { return r.updateStatus(ctx, &internalHost) }, &res, &err)

		log.V(3).Info("status", "status", internalHost.Status, "err", err, "res", res)
	}()

	kdexv1alpha1.SetConditions(
		&internalHost.Status.Conditions,
		kdexv1alpha1.ConditionStatuses{
			Degraded:    metav1.ConditionFalse,
			Progressing: metav1.ConditionTrue,
			Ready:       metav1.ConditionUnknown,
		},
		kdexv1alpha1.ConditionReasonReconciling,
		"Reconciling",
	)

	// fail ends the reconcile on err. An optimistic-lock conflict writing an
	// owned object is not a fault: it requeues within a second and the host
	// keeps its status, until the conflicts persist (see onConflict).
	// Anything else marks the host Degraded and is returned for
	// controller-runtime to retry. See kdex-tech/host-manager#327.
	fail := func(err error) (ctrl.Result, error) {
		res, ok, failErr := transient.onConflict(err)
		if ok {
			log.V(1).Info("conflict writing an owned object; requeueing", "after", res.RequeueAfter, "err", err.Error())
			return res, nil
		}
		return ctrl.Result{}, r.returnDegraged(&internalHost, failErr)
	}

	backendRefs := []kdexv1alpha1.KDexObjectReference{}
	defaultBackendServerImage := r.Configuration.BackendDefault.ServerImage
	packageRefs := []kdexv1alpha1.PackageReference{}
	// hostScopeRefs are the package refs every page imports: only the theme's
	// and the host's scriptLibraryRef. packageRefs is the host-wide aggregate
	// that feeds the packages image and importmap, never a page's imports.
	hostScopeRefs := []kdexv1alpha1.PackageReference{}
	requiredBackends := []resolvedBackend{}
	scriptDefs := []kdexv1alpha1.ScriptDef{}
	seenPaths := map[string]bool{}
	themeAssets := []kdexv1alpha1.Asset{}

	secrets, err := ResolveSecrets(ctx, r.Client, &internalHost.Status, internalHost.Namespace, internalHost.Spec.SecretSelector)
	if err != nil {
		return fail(err)
	}

	themeObj, shouldReturn, r1, err := ResolveKDexObjectReference(ctx, r.Client, &internalHost, &internalHost.Status.Conditions, internalHost.Spec.ThemeRef, r.RequeueDelay)
	if shouldReturn {
		return r1, err
	}

	if themeObj != nil {
		CollectBackend(defaultBackendServerImage, &backendRefs, themeObj)

		internalHost.Status.Attributes["theme.generation"] = fmt.Sprintf("%d", themeObj.GetGeneration())

		var themeSpec *kdexv1alpha1.KDexThemeSpec
		switch v := themeObj.(type) {
		case *kdexv1alpha1.KDexTheme:
			themeSpec = &v.Spec
		case *kdexv1alpha1.KDexClusterTheme:
			themeSpec = &v.Spec
		}

		themeAssets = themeSpec.Assets

		themeScriptLibraryObj, shouldReturn, r1, err := ResolveKDexObjectReference(ctx, r.Client, &internalHost, &internalHost.Status.Conditions, themeSpec.ScriptLibraryRef, r.RequeueDelay)
		if shouldReturn {
			return r1, err
		}

		if themeScriptLibraryObj != nil {
			internalHost.Status.Attributes["theme.scriptLibrary.generation"] = fmt.Sprintf("%d", themeScriptLibraryObj.GetGeneration())

			var scriptLibrary kdexv1alpha1.KDexScriptLibrarySpec

			switch v := themeScriptLibraryObj.(type) {
			case *kdexv1alpha1.KDexScriptLibrary:
				scriptLibrary = v.Spec
			case *kdexv1alpha1.KDexClusterScriptLibrary:
				scriptLibrary = v.Spec
			}

			if scriptLibrary.PackageReference != nil {
				hostScopeRefs = append(hostScopeRefs, *scriptLibrary.PackageReference)
			}
			scriptDefs = append(scriptDefs, scriptLibrary.Scripts...)
		}
	}

	scriptLibraryObj, shouldReturn, r1, err := ResolveKDexObjectReference(ctx, r.Client, &internalHost, &internalHost.Status.Conditions, internalHost.Spec.ScriptLibraryRef, r.RequeueDelay)
	if shouldReturn {
		return r1, err
	}

	if scriptLibraryObj != nil {
		CollectBackend(defaultBackendServerImage, &backendRefs, scriptLibraryObj)

		internalHost.Status.Attributes["scriptLibrary.generation"] = fmt.Sprintf("%d", scriptLibraryObj.GetGeneration())

		var scriptLibrary kdexv1alpha1.KDexScriptLibrarySpec

		switch v := scriptLibraryObj.(type) {
		case *kdexv1alpha1.KDexScriptLibrary:
			scriptLibrary = v.Spec
		case *kdexv1alpha1.KDexClusterScriptLibrary:
			scriptLibrary = v.Spec
		}

		if scriptLibrary.PackageReference != nil {
			hostScopeRefs = append(hostScopeRefs, *scriptLibrary.PackageReference)
		}
		scriptDefs = append(scriptDefs, scriptLibrary.Scripts...)
	}

	// The host-wide aggregate starts with the host-scope refs, in the same
	// order (theme's library, then the host's); the utility pages' and
	// pages' refs follow.
	packageRefs = append(packageRefs, hostScopeRefs...)

	// reached records where each package ref came from, to decide a
	// package at two versions by the sources this host reaches (#327).
	reached := newHostPackageSources()
	reached.hostScope(hostScopeRefs)

	var utilityPages kdexv1alpha1.KDexInternalUtilityPageList
	if err := r.List(ctx, &utilityPages, client.InNamespace(r.ControllerNamespace), client.MatchingFields{internal.HOST_INDEX_KEY: r.FocalHost}); err != nil {
		return fail(fmt.Errorf("failed to list utility pages: %w", err))
	}

	for _, utilityPageType := range []kdexv1alpha1.KDexUtilityPageType{
		kdexv1alpha1.AnnouncementUtilityPageType,
		kdexv1alpha1.ConsentUtilityPageType,
		kdexv1alpha1.ErrorUtilityPageType,
		kdexv1alpha1.LoginUtilityPageType,
	} {
		generationKey := fmt.Sprintf("utilityPage.%s.generation", utilityPageType)
		pageHandler := r.HostHandler.GetUtilityPageHandler(utilityPageType)
		listed := listedUtilityPage(utilityPages.Items, utilityPageType, pageHandler.Name)
		if pageHandler.Name == "" && listed != nil {
			// Consent never waits: its page can stay unregistered for good
			// (a broken archetype, header, footer or script reference), and
			// the consent flow serves the built-in page while it has no
			// handler. Waiting would keep the host from Ready forever.
			if utilityPageType == kdexv1alpha1.ConsentUtilityPageType {
				delete(internalHost.Status.Attributes, generationKey)
				continue
			}
			log.V(2).Info("waiting for host handler to warm up (utility page missing)", "type", utilityPageType)
			return ctrl.Result{RequeueAfter: r.warmupRequeue()}, nil
		}

		packageRefs = append(packageRefs, pageHandler.PackageReferences...)
		reached.addPage(pageHandler)
		backendRefs = append(backendRefs, pageHandler.RequiredBackends...)
		// we don't add page scripts here, because they are added by the pages

		var generation int64
		if listed != nil {
			generation = listed.GetGeneration()
		}
		internalHost.Status.Attributes[generationKey] = fmt.Sprintf("%d", generation)
	}

	if internalHost.Spec.IsConfigured(defaultBackendServerImage) {
		// An empty ingressPath is skipped and reported below (#187); it
		// claims no path, so two of them are not a "duplicated path".
		if internalHost.Spec.IngressPath != "" {
			seenPaths[internalHost.Spec.IngressPath] = true
		}
		requiredBackends = append(requiredBackends, resolvedBackend{
			Backend:   internalHost.Spec.Backend,
			Kind:      "KDexHost",
			Name:      internalHost.Name,
			Namespace: internalHost.Namespace,
		})
	}

	var bindings kdexv1alpha1.KDexPageList
	if err := r.List(ctx, &bindings, client.InNamespace(r.ControllerNamespace), client.MatchingFields{internal.HOST_INDEX_KEY: r.FocalHost}); err != nil {
		return fail(fmt.Errorf("failed to list page bindings: %w", err))
	}

	pageHandlers := r.HostHandler.Pages.List()
	if len(bindings.Items) != len(pageHandlers) {
		log.V(2).Info("waiting for host handler to warm up (page count mismatch)", "clusterCount", len(bindings.Items), "handlerCount", len(pageHandlers))
		return ctrl.Result{RequeueAfter: r.warmupRequeue()}, nil
	}

	for _, pageHandler := range pageHandlers {
		if seenPaths[pageHandler.Page.BasePath] {
			err = fmt.Errorf(
				"duplicated path %s, paths must be unique across backends and pages, obj: %s/%s, kind: %s",
				pageHandler.Page.BasePath, r.ControllerNamespace, pageHandler.Name, "KDexPage",
			)

			return fail(err)
		}
		seenPaths[pageHandler.Page.BasePath] = true

		if pageHandler.Page.PatternPath != "" {
			if seenPaths[pageHandler.Page.PatternPath] {
				err = fmt.Errorf(
					"duplicated path %s, paths must be unique across backends and pages, obj: %s/%s, kind: %s",
					pageHandler.Page.PatternPath, r.ControllerNamespace, pageHandler.Name, "KDexPage",
				)

				return fail(err)
			}
			seenPaths[pageHandler.Page.PatternPath] = true
		}

		packageRefs = append(packageRefs, pageHandler.PackageReferences...)
		reached.addPage(pageHandler)
		backendRefs = append(backendRefs, pageHandler.RequiredBackends...)
		// we don't add page scripts here, because they are added by the pages
	}

	uniqueBackendRefs := UniqueBackendRefs(backendRefs)
	settledPackageRefs := UniquePackageRefs(packageRefs)
	// convergenceTimedOut: package versions no reached source declares
	// have been waited on past packageConvergenceWaitLimit.
	convergenceTimedOut := false
	if hasPackageAtTwoVersions(settledPackageRefs) {
		// Usually a shared script library changing version while the pages
		// that reach it re-render one by one. See settlePackageVersions
		// (#327).
		live, err := livePackageVersions(ctx, r.Client, settledPackageRefs, reached)
		if err != nil {
			return fail(err)
		}
		settled, dropped, waiting := settlePackageVersions(settledPackageRefs, live)
		if waiting {
			now := r.clock()
			since, first := r.packageWaits.start(req.NamespacedName, now)
			if now.Sub(since) < packageConvergenceWaitLimit {
				msg := "package versions are converging and no source declares any of them yet; waiting"
				if first {
					log.Info(msg, "limit", packageConvergenceWaitLimit, "holders", reached.holdersOf(settledPackageRefs))
				} else {
					log.V(1).Info(msg, "since", since)
				}
				return transient.wait(packageConvergenceRequeueDelay), nil
			}
			convergenceTimedOut = true
		} else {
			r.packageWaits.stop(req.NamespacedName)
			settledPackageRefs = settled
			if len(dropped) > 0 {
				// The pages holding a dropped version re-render on the
				// library change that dropped it (KDexPage's script
				// library watch); until then this repeats on every host
				// reconcile, so it stays at V(1).
				log.V(1).Info("package versions are converging; using the versions their sources declare now",
					"dropped", dropped, "heldBy", reached.holdersOf(dropped))
			}
		}
	} else {
		r.packageWaits.stop(req.NamespacedName)
	}
	uniquePackageRefs, err := packageRefsForIPR(internalHost.Namespace, settledPackageRefs)
	if err != nil {
		if convergenceTimedOut {
			err = fmt.Errorf("package versions did not converge within %s: %w", packageConvergenceWaitLimit, err)
		}
		return fail(err)
	}
	uniqueScriptDefs := UniqueScriptDefs(scriptDefs)

	log.V(2).Info(
		"collected references",
		"uniqueBackendRefs", uniqueBackendRefs,
		"uniquePackageRefs", uniquePackageRefs,
		"uniqueScriptDefs", uniqueScriptDefs,
	)

	for _, ref := range uniqueBackendRefs {
		var backend kdexv1alpha1.Backend

		obj, shouldReturn, r1, err := ResolveKDexObjectReference(ctx, r.Client, &internalHost, &internalHost.Status.Conditions, &ref, r.RequeueDelay)
		if shouldReturn {
			log.Error(
				err,
				"failed to resolve backend",
				"backendRef", ref,
			)
			return r1, err
		}
		if obj == nil {
			continue
		}

		switch v := obj.(type) {
		case *kdexv1alpha1.KDexClusterApp:
			backend = v.Spec.Backend
		case *kdexv1alpha1.KDexClusterScriptLibrary:
			backend = v.Spec.Backend
		case *kdexv1alpha1.KDexClusterTheme:
			backend = v.Spec.Backend
		case *kdexv1alpha1.KDexApp:
			backend = v.Spec.Backend
		case *kdexv1alpha1.KDexScriptLibrary:
			backend = v.Spec.Backend
		case *kdexv1alpha1.KDexTheme:
			backend = v.Spec.Backend
		default:
			continue
		}

		if backend.IngressPath != "" {
			if seenPaths[backend.IngressPath] {
				err = fmt.Errorf(
					"duplicated path %s, paths must be unique across backends and pages, obj: %s/%s, kind: %s",
					backend.IngressPath, ref.Namespace, ref.Name, ref.Kind,
				)

				return fail(err)
			}
			seenPaths[backend.IngressPath] = true
		}

		requiredBackends = append(requiredBackends, resolvedBackend{
			Backend:   backend,
			Kind:      ref.Kind,
			Name:      ref.Name,
			Namespace: ref.Namespace,
		})
	}

	// A configured backend with an empty ingressPath is a config error: it
	// would be routed at "" (which the apiserver rejects, taking the whole
	// route with it) and deployed with PATH_PREFIX="". Skip it entirely (no
	// route, no Deployment, no Service; cleanupObsoleteBackends removes any
	// an earlier reconcile created) and report it on Degraded, so the rest
	// of the host still routes (#187).
	requiredBackends, emptyPathBackends := splitEmptyIngressPaths(requiredBackends, defaultBackendServerImage)
	degradedCauses := emptyIngressPathCauses(emptyPathBackends)
	if len(emptyPathBackends) > 0 {
		log.V(1).Info("skipping backends with an empty ingressPath", "backends", backendLabels(emptyPathBackends))
	}

	log.V(2).Info(
		"collected backends",
		"requiredBackends", requiredBackends,
	)

	var functions kdexv1alpha1.KDexFunctionList
	if err := r.List(ctx, &functions, client.InNamespace(r.ControllerNamespace), client.MatchingFields{internal.HOST_INDEX_KEY: r.FocalHost}); err != nil {
		return fail(fmt.Errorf("failed to list functions: %w", err))
	}

	// Sort functions by CreationTimestamp ASC so the earliest-created
	// owner of any duplicated route path is the one that survives this
	// reconcile. Later duplicates (typically sniffer-created stragglers
	// from kdex-tech/host-manager#31) are logged and skipped instead of
	// aborting the whole reconcile.
	slices.SortStableFunc(functions.Items, func(a, b kdexv1alpha1.KDexFunction) int {
		return a.CreationTimestamp.Compare(b.CreationTimestamp.Time)
	})

	// duplicatedFunctions is reported on the host status so operators can
	// see which sniffer-created stragglers were skipped this reconcile,
	// without losing the rest of the routing table to a single conflict.
	// See kdex-tech/host-manager#31.
	duplicatedFunctions := []string{}
	for _, function := range functions.Items {
		var conflicted string
		for routePath := range function.Spec.API.Paths {
			if seenPaths[routePath] {
				conflicted = routePath
				break
			}
		}
		if conflicted != "" {
			duplicatedFunctions = append(duplicatedFunctions, fmt.Sprintf("%s/%s (path %s)", function.Namespace, function.Name, conflicted))
			log.Info(
				"skipping function with duplicated path; earlier-created owner wins",
				"namespace", function.Namespace,
				"name", function.Name,
				"path", conflicted,
				"kind", "KDexFunction",
			)
			continue
		}
		for routePath := range function.Spec.API.Paths {
			seenPaths[routePath] = true
		}
	}
	if len(duplicatedFunctions) > 0 {
		internalHost.Status.Attributes["duplicatedFunctions"] = strings.Join(duplicatedFunctions, ", ")
	} else {
		delete(internalHost.Status.Attributes, "duplicatedFunctions")
	}

	iprBackend, importMap, shouldReturn, r1, err := r.handleInternalPackageReferences(ctx, &internalHost, uniquePackageRefs, secrets)
	if shouldReturn {
		if r1.RequeueAfter > 0 {
			return r1, err
		}
		return fail(err)
	}

	// A soft requeue (shouldReturn=false but RequeueAfter set) means the
	// front-end packages image is still (re)building. We deliberately do NOT
	// return here: the reconcile continues through backend setup and SetHost so
	// backend KDexFunction routes are registered regardless of front-end
	// package state. The requeue is applied at the end, after function setup.
	// See kdex-tech/host-manager#117.
	packagesRequeue := r1

	// The KIPR is built from the page store, where a blocked page keeps its
	// last good render and an unreconciled spec edit has not landed yet. So
	// while any page is not current, the package set may lag what the pages
	// now reference (an app bumped 0.3.1 -> 0.3.2 does not ship). Keep
	// serving it, but say so on PackagesReady and requeue softly, exactly as
	// a (re)building packages image does. The KDexPage watch wakes the host
	// when a page's status changes, so this clears as soon as the pages are
	// Ready. See #300.
	if notCurrent := pagesNotCurrent(bindings.Items); len(notCurrent) > 0 {
		msg := stalePackagesMessage(notCurrent)
		if c := meta.FindStatusCondition(internalHost.Status.Conditions, ConditionTypePackagesReady); c != nil &&
			c.Status == metav1.ConditionFalse && c.Reason != string(pagesNotReadyReason) {
			msg = c.Message + "; " + msg
		}
		setPackagesReadyCondition(&internalHost.Status.Conditions, metav1.ConditionFalse, string(pagesNotReadyReason), msg)
		packagesRequeue = ctrl.Result{RequeueAfter: r.RequeueDelay}
	}

	if iprBackend != nil {
		requiredBackends = append(requiredBackends, *iprBackend)
	}

	deployments := make([]*appsv1.Deployment, 0, len(requiredBackends))
	for _, backend := range requiredBackends {
		name := fmt.Sprintf("%s-%s", internalHost.Name, backend.Name)

		dep, err := r.createOrUpdateBackendDeployment(ctx, &internalHost, name, backend, secrets)
		if err != nil {
			return fail(err)
		}

		_, err = r.createOrUpdateBackendService(ctx, &internalHost, name, backend)
		if err != nil {
			return fail(err)
		}

		deployments = append(deployments, dep)
	}

	if err := r.cleanupObsoleteBackends(ctx, &internalHost, requiredBackends); err != nil {
		log.V(2).Info("cleanup obsolete backends failed, requeueing", "err", err)

		return ctrl.Result{RequeueAfter: r.RequeueDelay}, nil
	}

	if internalHost.Spec.Routing.Strategy == kdexv1alpha1.HTTPRouteRoutingStrategy {
		_, err = r.createOrUpdateHTTPRoute(ctx, &internalHost, requiredBackends)
		if err != nil {
			return fail(err)
		}
	} else {
		_, err = r.createOrUpdateIngress(ctx, &internalHost, requiredBackends, secrets)
		if err != nil {
			return fail(err)
		}
	}

	issuer := fmt.Sprintf("%s://%s", internalHost.Spec.Routing.Scheme, internalHost.Spec.Routing.Domains[0])

	// White-label API token prefix: per-host spec wins, else the
	// NexusConfiguration framework default. Empty => bare "v4.public." tokens.
	apiTokenPrefix := resolveAPITokenPrefix(internalHost.Spec.Auth, r.Configuration)
	apiTokenMaxTTL, err := resolveAPITokenMaxTTL(internalHost.Spec.Auth)
	if err != nil {
		return fail(err)
	}

	authConfigBuilder := auth.NewConfigBuilder().WithAuthClientLoader(
		func() (map[string]auth.AuthClient, error) {
			return auth.AuthClientLoader(
				secrets,
			)
		},
	).WithKeyLoader(
		func() (*keys.KeyPairs, error) {
			return keys.LoadOrGenerateKeyPair(
				secrets,
				internalHost.Spec.DevMode,
			)
		},
	).WithOIDCClientConfigLoader(
		func() (*auth.OIDCClientConfig, error) {
			return auth.OIDCConfigLoader(
				secrets,
				internalHost.Spec.DevMode,
			)
		},
	).WithAPITokenManagerLoader(
		func() (*apitoken.TokenManager, error) {
			tm, err := apitoken.APITokenManagerLoader(
				issuer,
				secrets,
				apitoken.RevocationCache(r.HostHandler.GetCacheManager()),
				internalHost.Spec.DevMode,
			)
			if err != nil {
				return nil, err
			}
			if tm != nil {
				tm.WithTokenPrefix(apiTokenPrefix).WithMaxTTL(apiTokenMaxTTL)
			}
			return tm, nil
		},
	).WithAudience(
		issuer,
	).WithIssuer(
		issuer,
	).WithDevMode(
		internalHost.Spec.DevMode,
	).WithCacheManager(
		r.HostHandler.GetCacheManager(),
	).WithRefreshGraceWindow(
		r.RefreshGraceWindow,
	)

	// EffectiveAuth composes the host's own auth with the KDexHostExtensions
	// nexus-manager applied (host claimMappings first, anonymousEntitlements
	// unioned), so every mapper and the anonymous checker see one set.
	authConfig, err := authConfigBuilder.Build(internalHost.Spec.EffectiveAuth())
	if err != nil {
		return fail(err)
	}

	// lookupSources are the Secrets the lookups below read: a grant input
	// (grantInputsDigest), like the role tables.
	lookupSources := secrets.Filter(auth.IsSubjectSecret)
	authLookups := []auth.Lookup{
		auth.NewSecretLookup(secrets),
	}

	// Every active http-lookup-auth Secret, in name order, after the
	// SecretLookup: [ldap?, SecretLookup, http lookups...]. The digest reads
	// the same selection (httpLookupSecrets), so it covers each one (#235).
	httpAuthLookups, err := httpLookups(secrets)
	if err != nil {
		return fail(err)
	}
	authLookups = append(authLookups, httpAuthLookups...)
	lookupSources = append(lookupSources, httpLookupSecrets(secrets)...)

	ldapSecret := secrets.Find(func(s corev1.Secret) bool { return s.Annotations["kdex.dev/secret-type"] == "ldap" })
	if ldapSecret != nil {
		// Put ldap lookup first
		authLookups = append([]auth.Lookup{auth.NewLDAPLookup(*ldapSecret)}, authLookups...)
		lookupSources = append(lookupSources, *ldapSecret)
	}

	rp, err := auth.NewRoleProvider(
		ctx,
		r.Client,
		internalHost.Name,
		internalHost.Namespace,
		authLookups,
	)
	if err != nil {
		return fail(err)
	}

	eventDispatcher, err := auth.NewEventDispatcherFromSecrets(internalHost.Name, secrets, logf.FromContext(ctx))
	if err != nil {
		return fail(err)
	}

	authExchanger, err := auth.NewExchanger(ctx, *authConfig, r.HostHandler.GetCacheManager(), rp, eventDispatcher)
	if err != nil {
		return fail(err)
	}

	for _, dep := range deployments {
		if dep == nil {
			continue
		}
		ready := false
		for _, cond := range dep.Status.Conditions {
			if cond.Type == appsv1.DeploymentAvailable && cond.Status == corev1.ConditionTrue {
				ready = true
			}
		}

		if !ready {
			kdexv1alpha1.SetConditions(
				&internalHost.Status.Conditions,
				kdexv1alpha1.ConditionStatuses{
					Degraded:    metav1.ConditionFalse,
					Progressing: metav1.ConditionTrue,
					Ready:       metav1.ConditionFalse,
				},
				kdexv1alpha1.ConditionReasonReconciling,
				fmt.Sprintf("Waiting for deployment/%s to be ready.", dep.Name),
			)

			log.V(2).Info(
				"waiting for deployments",
				"deployment", dep.Name,
				"conditions", dep.Status.Conditions,
			)

			return ctrl.Result{RequeueAfter: r.RequeueDelay}, nil
		}

		internalHost.Status.Attributes[dep.Name+".deployment"] = "ready"
	}

	reconcileTime := time.Now()

	log.V(3).Info("deployments ready, about to set host")

	initialPaths := r.collectInitialPaths(requiredBackends, functions)

	log.V(3).Info("collected initial paths", "paths", initialPaths)

	snif := r.requestSniffer(ctx, log, &internalHost, &functions, reconcileTime)

	translationOrder := make([]string, 0, len(internalHost.Spec.InternalTranslationRefs))
	for _, ref := range internalHost.Spec.InternalTranslationRefs {
		translationOrder = append(translationOrder, ref.Name)
	}
	r.HostHandler.SetTranslationOrder(translationOrder)

	r.HostHandler.SetHost(
		ctx,
		&internalHost.Spec.KDexHostSpec,
		&internalHost.Status,
		UniquePackageRefs(hostScopeRefs),
		themeAssets,
		uniqueScriptDefs,
		importMap,
		initialPaths,
		functions.Items,
		authExchanger,
		authConfig,
		internalHost.Spec.Routing.Scheme,
		snif,
		reconcileTime,
	)
	hostSet = true

	log.V(3).Info("host has been set")

	// A grant input change (grantInputsDigest) rebuilt rp and the Exchanger
	// above, but the grant cache outlives the swap, so cached resolves would
	// keep the old grants until they expire. Bump only now, after SetHost: a
	// bump before the swap would let a request re-resolve against the old
	// provider and cache its grants under the new generation. Never on the
	// first build in this process, and never when no input moved. The digest
	// is committed only once the bump lands; a failed bump requeues, and the
	// next reconcile retries it (#319).
	var grantRetry ctrl.Result
	grantDigest := grantInputsDigest(rp, lookupSources, effectiveClaimMappings(&internalHost.Spec))
	if !r.grantTables.moved(grantDigest) {
		r.grantTables.commit(grantDigest)
	} else if bumpErr := r.bumpGrantGeneration(ctx, authExchanger); bumpErr != nil {
		log.Error(bumpErr, "could not bump the grant generation after a grant input changed; the next reconcile retries it",
			"after", r.RequeueDelay)
		grantRetry = ctrl.Result{RequeueAfter: r.RequeueDelay}
	} else {
		log.Info("a grant input changed (KDexRoles, KDexRoleBindings, lookup Secrets or claimMappings); bumped the grant generation")
		r.grantTables.commit(grantDigest)
	}

	// Function routes are now registered (SetHost above). If the front-end
	// packages image is still (re)building, or the package set may be stale
	// behind pages that are not current, surface the host as Progressing
	// (the dedicated PackagesReady=False condition pinpoints the cause) and
	// requeue — without having gated backend function delivery on it. See
	// kdex-tech/host-manager#117 and #300.
	if packagesRequeue.RequeueAfter > 0 {
		msg := "functions registered; waiting for packages image"
		if c := meta.FindStatusCondition(internalHost.Status.Conditions, ConditionTypePackagesReady); c != nil && c.Reason == string(pagesNotReadyReason) {
			msg = "functions registered; " + c.Message
		}
		kdexv1alpha1.SetConditions(
			&internalHost.Status.Conditions,
			kdexv1alpha1.ConditionStatuses{
				Degraded:    metav1.ConditionFalse,
				Progressing: metav1.ConditionTrue,
				Ready:       metav1.ConditionFalse,
			},
			kdexv1alpha1.ConditionReasonReconcileSuccess,
			msg,
		)
		// Runs AFTER the SetConditions above so it has the last word on
		// Degraded specifically -- see setRouteCollisionCondition.
		r.setRouteCollisionCondition(&internalHost, degradedCauses)
		log.V(1).Info("reconciled; packages image pending")
		if grantRetry.RequeueAfter > 0 && grantRetry.RequeueAfter < packagesRequeue.RequeueAfter {
			return grantRetry, nil
		}
		return packagesRequeue, nil
	}

	kdexv1alpha1.SetConditions(
		&internalHost.Status.Conditions,
		kdexv1alpha1.ConditionStatuses{
			Degraded:    metav1.ConditionFalse,
			Progressing: metav1.ConditionFalse,
			Ready:       metav1.ConditionTrue,
		},
		kdexv1alpha1.ConditionReasonReconcileSuccess,
		"Reconciliation successful",
	)
	// Runs AFTER the SetConditions above so it has the last word on Degraded
	// specifically -- see setRouteCollisionCondition.
	r.setRouteCollisionCondition(&internalHost, degradedCauses)

	log.V(1).Info("reconciled")

	return grantRetry, nil
}

// functionHostWatchPredicate decides which KDexFunction events fan out to the
// focal KDexInternalHost reconcile (which rebuilds the host mux via SetHost).
//
// #112 added GenerationChangedPredicate here to drop the high-frequency
// status writes that origin/FaaS function observers emit every RequeueDelay
// (which otherwise drove a full host reconcile per observe tick). But the host
// mounts a function's proxy route only when the function is Ready with a
// populated Status.URL (see host.go), so a status-only Pending->Ready / URL
// transition MUST reach the host — GenerationChangedPredicate dropped it,
// leaving newly-Ready routes unregistered until a host-manager restart
// (kdex-tech/host-manager#116).
//
// This predicate passes Create/Delete (initial wiring + teardown), spec
// (generation) changes, AND route-relevant status transitions (Ready flips,
// Status.URL changes), while still filtering the steady-state status churn
// #112 targeted.
var functionHostWatchPredicate = predicate.Funcs{
	CreateFunc:  func(event.CreateEvent) bool { return true },
	DeleteFunc:  func(event.DeleteEvent) bool { return true },
	GenericFunc: func(event.GenericEvent) bool { return true },
	UpdateFunc: func(e event.UpdateEvent) bool {
		oldFn, ok1 := e.ObjectOld.(*kdexv1alpha1.KDexFunction)
		newFn, ok2 := e.ObjectNew.(*kdexv1alpha1.KDexFunction)
		if !ok1 || !ok2 {
			// Unexpected type — don't silently drop it.
			return true
		}
		// Spec change.
		if oldFn.Generation != newFn.Generation {
			return true
		}
		// Route-relevant status transitions: readiness flip or URL change.
		// These are exactly the status fields host.go consults when deciding
		// whether (and where) to mount the function's proxy route.
		oldReady := oldFn.Status.State == kdexv1alpha1.KDexFunctionStateReady
		newReady := newFn.Status.State == kdexv1alpha1.KDexFunctionStateReady
		if oldReady != newReady {
			return true
		}
		return oldFn.Status.URL != newFn.Status.URL
	},
}

// hasFocalHost reports whether an event object belongs to the host this
// controller instance serves. It backs the controller-wide event filter, so a
// false here drops the event for EVERY source — Owns() included.
//
// That reach is why the KDexInternalPackageReferences arm matters: the KIPR is
// created with the HOST's name, and matching it against "<host>-packages" (the
// serving Deployment's name) matched nothing. Every KIPR event was discarded,
// including the status.attributes.image write that promotes a freshly built
// packages:N — so the packages Deployment kept serving N-1 until some unrelated
// reconcile happened to fire. See kdex-tech/host-manager#160.
//
// Types not named here fall through to true: this filter narrows to one host,
// it does not decide relevance.
func hasFocalHost(focalHost string, o client.Object) bool {
	switch t := o.(type) {
	case *kdexv1alpha1.KDexInternalHost:
		return t.Name == focalHost
	case *kdexv1alpha1.KDexInternalPackageReferences:
		// Name equality is the real invariant (the KIPR is created as
		// <host>); spec.hostRef is accepted too as the object's own
		// statement of ownership.
		return t.Name == focalHost || t.Spec.HostRef.Name == focalHost
	case *kdexv1alpha1.KDexPage:
		return t.Spec.HostRef.Name == focalHost
	default:
		return true
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *KDexInternalHostReconciler) SetupWithManager(mgr ctrl.Manager) error {
	err := r.indexers(mgr)
	if err != nil {
		return err
	}

	var enabledFilter = predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool {
			return hasFocalHost(r.FocalHost, e.Object)
		},
		UpdateFunc: func(e event.UpdateEvent) bool {
			return hasFocalHost(r.FocalHost, e.ObjectNew)
		},
		DeleteFunc: func(e event.DeleteEvent) bool {
			return hasFocalHost(r.FocalHost, e.Object)
		},
		GenericFunc: func(e event.GenericEvent) bool {
			return hasFocalHost(r.FocalHost, e.Object)
		},
	}

	b := ctrl.NewControllerManagedBy(mgr).
		// The reconciler's own Status().Update must not requeue it (#34),
		// but a status write by anyone else must: with LeaderElection off
		// (#290), the outgoing replica of a roll can write a stale status
		// that otherwise sticks. See internalHostWakePredicate (#323).
		For(
			&kdexv1alpha1.KDexInternalHost{},
			builder.WithPredicates(r.internalHostWakePredicate()),
		).
		Owns(&appsv1.Deployment{}).
		Owns(&corev1.Service{}).
		Owns(&kdexv1alpha1.KDexInternalPackageReferences{}).
		Owns(&networkingv1.Ingress{})

	ok, err := CRDExists(mgr, schema.GroupVersionKind{
		Group:   "gateway.networking.k8s.io",
		Version: "v1",
		Kind:    "HTTPRoute",
	})
	if err != nil {
		return err
	}
	if ok {
		b = b.Owns(&gatewayv1.HTTPRoute{})
	}

	return b.
		Watches(
			&kdexv1alpha1.KDexFunction{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
				fn, ok := o.(*kdexv1alpha1.KDexFunction)
				if !ok || fn.Spec.HostRef.Name != r.FocalHost {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      fn.Spec.HostRef.Name,
							Namespace: fn.Namespace,
						},
					},
				}
			}),
			// Fan out to the host on KDexFunction spec changes, creates,
			// deletes, AND route-relevant status transitions — but NOT on the
			// high-frequency steady-state status churn that origin/FaaS function
			// observers emit every RequeueDelay. See functionHostWatchPredicate.
			builder.WithPredicates(functionHostWatchPredicate)).
		Watches(
			&kdexv1alpha1.KDexScriptLibrary{},
			MakeHandlerByReferencePath(r.Client, r.Scheme, &kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalHostList{}, "{.Spec.ScriptLibraryRef}")).
		Watches(
			&kdexv1alpha1.KDexClusterScriptLibrary{},
			MakeHandlerByReferencePath(r.Client, r.Scheme, &kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalHostList{}, "{.Spec.ScriptLibraryRef}")).
		Watches(
			&kdexv1alpha1.KDexTheme{},
			MakeHandlerByReferencePath(r.Client, r.Scheme, &kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalHostList{}, "{.Spec.ThemeRef}")).
		Watches(
			&kdexv1alpha1.KDexClusterTheme{},
			MakeHandlerByReferencePath(r.Client, r.Scheme, &kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalHostList{}, "{.Spec.ThemeRef}")).
		Watches(
			&kdexv1alpha1.KDexInternalTranslation{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
				translation, ok := o.(*kdexv1alpha1.KDexInternalTranslation)
				if !ok || translation.Spec.HostRef.Name != r.FocalHost {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      translation.Spec.HostRef.Name,
							Namespace: translation.Namespace,
						},
					},
				}
			})).
		Watches(
			&kdexv1alpha1.KDexInternalUtilityPage{},
			MakeHandlerByReferencePath(r.Client, r.Scheme, &kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalHostList{}, "{.Spec.AnnouncementRef}", "{.Spec.ConsentRef}", "{.Spec.ErrorRef}", "{.Spec.LoginRef}")).
		Watches(
			&kdexv1alpha1.KDexPage{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
				page, ok := obj.(*kdexv1alpha1.KDexPage)
				if !ok || page.Spec.HostRef.Name != r.FocalHost {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      page.Spec.HostRef.Name,
							Namespace: page.Namespace,
						},
					},
				}
			})).
		Watches(
			&kdexv1alpha1.KDexRole{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
				scope, ok := obj.(*kdexv1alpha1.KDexRole)
				if !ok || scope.Spec.HostRef.Name != r.FocalHost {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      scope.Spec.HostRef.Name,
							Namespace: scope.Namespace,
						},
					},
				}
			})).
		Watches(
			&kdexv1alpha1.KDexRoleBinding{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
				scopeBinding, ok := obj.(*kdexv1alpha1.KDexRoleBinding)
				if !ok || scopeBinding.Spec.HostRef.Name != r.FocalHost {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      scopeBinding.Spec.HostRef.Name,
							Namespace: scopeBinding.Namespace,
						},
					},
				}
			})).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
				secret, ok := obj.(*corev1.Secret)
				if !ok || !focalHostSelectsSecret(ctx, r.Client, r.ControllerNamespace, r.FocalHost, secret) {
					return nil
				}

				return []reconcile.Request{
					{
						NamespacedName: types.NamespacedName{
							Name:      r.FocalHost,
							Namespace: r.ControllerNamespace,
						},
					},
				}
			})).
		WithEventFilter(enabledFilter).
		// The capped backoff keeps a serving host from waiting minutes to
		// recover from a transient error (#327).
		WithOptions(hostControllerOptions("kdexinternalhost", mgr, maxReconcileBackoff)).
		Named("kdexinternalhost").
		Complete(r)
}

func (r *KDexInternalHostReconciler) collectInitialPaths(
	backends []resolvedBackend, functions kdexv1alpha1.KDexFunctionList,
) map[string]ko.PathInfo {
	initialPaths := map[string]ko.PathInfo{}

	for _, backend := range backends {
		if backend.Backend.IngressPath == "" {
			continue
		}

		// Determine description based on backend kind
		var description string
		var summary string

		switch backend.Kind {
		case "KDexApp", "KDexClusterApp":
			summary = fmt.Sprintf("Application: %s", backend.Name)
			description = fmt.Sprintf("Backend service for KDex application %s", backend.Name)
		case "KDexFunction":
			summary = fmt.Sprintf("Function: %s", backend.Name)
			description = fmt.Sprintf("Backend service for KDex function %s", backend.Name)
		case "KDexTheme", "KDexClusterTheme":
			summary = fmt.Sprintf("Theme Assets: %s", backend.Name)
			description = fmt.Sprintf("Backend service for KDex theme %s assets", backend.Name)
		case "KDexScriptLibrary", "KDexClusterScriptLibrary":
			summary = fmt.Sprintf("Script Library: %s", backend.Name)
			description = fmt.Sprintf("Backend service for KDex script library %s", backend.Name)
		case "KDexInternalPackageReferences":
			summary = "Package Modules"
			description = "Backend service for serving npm package modules"
		default:
			summary = fmt.Sprintf("Backend: %s", backend.Name)
			description = fmt.Sprintf("Backend service for %s", backend.Name)
		}

		// Register wildcard path for static assets
		// Ensure path ends with slash before appending wildcard
		basePath := backend.Backend.IngressPath
		if !strings.HasSuffix(basePath, "/") {
			basePath += "/"
		}
		wildcardPath := basePath + "{path...}"

		pathInfo := ko.PathInfo{
			API: ko.OpenAPI{
				BasePath: basePath,
				Paths: map[string]ko.PathItem{
					wildcardPath: {
						Description: description,
						// Create generic GET operation for static content
						Get: &openapi.Operation{
							Description: "GET " + description,
							OperationID: backend.Name + "-get",
							Parameters: openapi.Parameters{
								ko.WildcardPathParam("path", "The path to the static resource"),
							},
							Responses: openapi.NewResponses(
								openapi.WithName("200", &openapi.Response{
									Content: openapi.NewContentWithSchema(
										&openapi.Schema{
											Format: "binary",
											Type:   &openapi.Types{openapi.TypeString},
										},
										[]string{"*/*"},
									),
									Description: new("Static content"),
									Headers: openapi.Headers{
										"Content-Type": &openapi.HeaderRef{
											Value: &openapi.Header{
												Parameter: openapi.Parameter{
													Description: "The MIME type of the file (image/png, text/css, text/html, etc.)",
													Schema: openapi.NewSchemaRef("", &openapi.Schema{
														Type: &openapi.Types{openapi.TypeString},
													}),
												},
											},
										},
									},
								}),
								openapi.WithName("404", &openapi.Response{
									Description: new("Resource not found"),
								}),
							),
							Summary: "GET " + summary,
							Tags:    []string{"backend"},
						},
						Summary: summary,
					},
				},
			},
			Type: ko.BackendPathType,
		}

		initialPaths[pathInfo.API.BasePath] = pathInfo
	}

	for _, function := range functions.Items {
		// internal functions are reachable only at their cluster-local
		// Knative URL; keep them out of the host's registered paths so they
		// are neither advertised in /-/openapi nor routable through the host
		// mux. See kdex-tech/kdex-crds#6.
		if function.Spec.Internal {
			continue
		}
		pathInfo := ko.PathInfo{
			API:           *ko.FromKDexAPI(&function.Spec.API),
			AutoGenerated: function.Spec.GetMetadata().AutoGenerated,
			Metadata:      function.Spec.GetMetadata().Metadata,
			Type:          ko.FunctionPathType,
		}
		initialPaths[function.Spec.API.BasePath] = pathInfo
	}

	return initialPaths
}

func (r *KDexInternalHostReconciler) createIPRBackend(
	internalHost *kdexv1alpha1.KDexInternalHost,
	image string,
) resolvedBackend {
	be := kdexv1alpha1.Backend{
		IngressPath:           internal.MODULE_PATH,
		StaticImage:           image,
		StaticImagePullPolicy: corev1.PullIfNotPresent,
	}

	if internalHost.Spec.Env != nil {
		be.Env = append(be.Env, internalHost.Spec.Env...)
	}

	// Synthetic Backend for the packages
	packagesBackend := resolvedBackend{
		Backend: be,
		Name:    "packages",
		Kind:    "KDexInternalPackageReferences",
	}

	return packagesBackend
}

// ConditionTypePackagesReady is a host status condition dedicated to the
// front-end packages image build. Surfacing front-end package state on its own
// condition (rather than collapsing it into the host's overall Ready/Degraded,
// which also covers backend functions) lets a front-end package failure be
// observed independently and keeps it from gating backend function delivery.
// See kdex-tech/host-manager#117.
const ConditionTypePackagesReady = "PackagesReady"

func setPackagesReadyCondition(conditions *[]metav1.Condition, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(conditions, metav1.Condition{
		Type:    ConditionTypePackagesReady,
		Status:  status,
		Reason:  reason,
		Message: message,
	})
}

// pagesNotReadyReason is the PackagesReady reason while some of the host's
// pages are not Ready or have an unreconciled spec edit. Controller-local:
// ConditionReason is a bare string type (see routeCollisionConditionReason).
const pagesNotReadyReason kdexv1alpha1.ConditionReason = "PagesNotReady"

// stalePackagesMessageLimit caps how many page names the stale-package
// message lists, so a host with many blocked pages keeps a short condition.
const stalePackagesMessageLimit = 5

// pagesNotCurrent returns, in list order, the names of the pages whose page
// handler may not reflect their current spec and references: not Ready (a
// blocked page keeps serving its last good render from the page store), or
// not yet reconciled at their current generation.
func pagesNotCurrent(pages []kdexv1alpha1.KDexPage) []string {
	var names []string
	for i := range pages {
		p := &pages[i]
		if !meta.IsStatusConditionTrue(p.Status.Conditions, string(kdexv1alpha1.ConditionTypeReady)) ||
			p.Status.ObservedGeneration != p.Generation {
			names = append(names, p.Name)
		}
	}
	return names
}

// stalePackagesMessage names the pages, sorted, that may hold the package set
// back, listing at most stalePackagesMessageLimit of them.
func stalePackagesMessage(names []string) string {
	sorted := slices.Sorted(slices.Values(names))
	shown := sorted[:min(len(sorted), stalePackagesMessageLimit)]
	more := ""
	if n := len(sorted) - len(shown); n > 0 {
		more = fmt.Sprintf(" and %d more", n)
	}
	return fmt.Sprintf("package set may be stale: pages [%s]%s not Ready", strings.Join(shown, ", "), more)
}

// packagesPendingOutcome builds the host's view while the front-end packages
// image is (re)building or has failed. Crucially it does NOT gate the rest of
// the host reconcile (backend function routes, ingress) on front-end package
// state: it sets the dedicated PackagesReady=False condition, reuses the
// last-known packages image/importmap so the existing packages route isn't
// dropped mid-rebuild, and returns a soft requeue the caller applies AFTER
// function route registration. See kdex-tech/host-manager#117.
func (r *KDexInternalHostReconciler) packagesPendingOutcome(
	internalHost *kdexv1alpha1.KDexInternalHost,
	reason, message string,
) (*resolvedBackend, string, ctrl.Result) {
	setPackagesReadyCondition(&internalHost.Status.Conditions, metav1.ConditionFalse, reason, message)

	lastImage := internalHost.Status.Attributes["packages.image"]
	lastImportMap := internalHost.Status.Attributes["packages.importmap"]
	requeue := ctrl.Result{RequeueAfter: r.RequeueDelay}

	if lastImage != "" {
		backend := r.createIPRBackend(internalHost, lastImage)
		return &backend, lastImportMap, requeue
	}
	return nil, lastImportMap, requeue
}

// packageConvergenceRequeueDelay is how soon a host reconcile that found a
// package at several versions, none of them declared by a live source yet,
// tries again. See settlePackageVersions (#327).
const packageConvergenceRequeueDelay = 2 * time.Second

// packageConvergenceWaitLimit bounds that wait, from its first occurrence.
// Versions no source has declared for this long are not converging: a
// library was deleted while pages still hold its versions, or a page never
// re-renders. The host then reports the two-versions error, Degraded,
// rather than wait forever with the status it had (#327).
const packageConvergenceWaitLimit = 60 * time.Second

// waitStarts remembers, per object, when a wait that is still going on
// began.
type waitStarts struct {
	mu    sync.Mutex
	since map[types.NamespacedName]time.Time
}

// start returns when key's current wait began, starting it at now if none
// is going on; first reports whether it started now.
func (w *waitStarts) start(key types.NamespacedName, now time.Time) (since time.Time, first bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if s, ok := w.since[key]; ok {
		return s, false
	}
	if w.since == nil {
		w.since = map[types.NamespacedName]time.Time{}
	}
	w.since[key] = now
	return now, true
}

// stop ends key's wait.
func (w *waitStarts) stop(key types.NamespacedName) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.since, key)
}

func (r *KDexInternalHostReconciler) createOrUpdatePackageReferences(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	internalPackageReferences *kdexv1alpha1.KDexInternalPackageReferences,
	packageReferences []kdexv1alpha1.PackageReference,
) (bool, error) {
	log := logf.FromContext(ctx)

	op, err := ctrl.CreateOrUpdate(
		ctx,
		r.Client,
		internalPackageReferences,
		func() error {
			if internalPackageReferences.CreationTimestamp.IsZero() {
				internalPackageReferences.Annotations = make(map[string]string)
				maps.Copy(internalPackageReferences.Annotations, internalHost.Annotations)
				internalPackageReferences.Labels = make(map[string]string)
				maps.Copy(internalPackageReferences.Labels, internalHost.Labels)

				internalPackageReferences.Labels["kdex.dev/packages"] = internalPackageReferences.Name

				internalPackageReferences.Spec.HostRef = corev1.LocalObjectReference{
					Name: internalHost.Name,
				}
			}

			internalPackageReferences.Spec.PackageReferences = packageReferences

			return ctrl.SetControllerReference(internalHost, internalPackageReferences, r.Scheme)
		},
	)

	log.V(2).Info(
		"createOrUpdatePackageReferences",
		"op", op,
		"attributes", internalPackageReferences.Status.Attributes,
		"generation", internalPackageReferences.Generation,
		"observedGeneration", internalPackageReferences.Status.ObservedGeneration,
		"packageReferences", internalPackageReferences.Spec.PackageReferences,
		"error", err,
	)

	// The caller reports err (see fail in Reconcile): a conflict requeues, and
	// anything else marks the host Degraded (#327).
	if err != nil {
		return true, err
	}

	return false, nil
}

func (r *KDexInternalHostReconciler) createOrUpdateIngress(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	backends []resolvedBackend,
	secrets kdexv1alpha1.Secrets,
) (controllerutil.OperationResult, error) {
	ingress := &networkingv1.Ingress{
		ObjectMeta: metav1.ObjectMeta{
			Name:      internalHost.Name,
			Namespace: internalHost.Namespace,
		},
	}

	op, err := ctrl.CreateOrUpdate(
		ctx,
		r.Client,
		ingress,
		func() error {
			if ingress.Annotations == nil {
				ingress.Annotations = make(map[string]string)
			}
			maps.Copy(ingress.Annotations, internalHost.Annotations)
			if ingress.Labels == nil {
				ingress.Labels = make(map[string]string)
			}
			maps.Copy(ingress.Labels, internalHost.Labels)

			if ingress.CreationTimestamp.IsZero() {
				ingress.Labels["kdex.dev/ingress"] = ingress.Name

				ingress.Spec = *r.getMemoizedIngress().DeepCopy()

				if ingress.Spec.DefaultBackend == nil {
					ingress.Spec.DefaultBackend = &networkingv1.IngressBackend{}
				}

				if ingress.Spec.DefaultBackend.Service == nil {
					ingress.Spec.DefaultBackend.Service = &networkingv1.IngressServiceBackend{}
				}

				ingress.Spec.DefaultBackend.Service.Name = r.ServiceName

				ingress.Spec.DefaultBackend.Service.Port.Name = "server"
				ingress.Spec.IngressClassName = internalHost.Spec.Routing.IngressClassName
			}

			pathType := networkingv1.PathTypePrefix
			rules := make([]networkingv1.IngressRule, 0, len(internalHost.Spec.Routing.Domains))

			for _, domain := range internalHost.Spec.Routing.Domains {
				rules = append(rules, networkingv1.IngressRule{
					Host: domain,
					IngressRuleValue: networkingv1.IngressRuleValue{
						HTTP: &networkingv1.HTTPIngressRuleValue{
							Paths: []networkingv1.HTTPIngressPath{
								{
									Path:     "/",
									PathType: &pathType,
									Backend: networkingv1.IngressBackend{
										Service: &networkingv1.IngressServiceBackend{
											Name: r.ServiceName,
											Port: networkingv1.ServiceBackendPort{
												Name: "server",
											},
										},
									},
								},
							},
						},
					},
				})
			}

			for _, rb := range backends {
				// Defence in depth: Reconcile already drops these (#187).
				if rb.Backend.IngressPath == "" {
					continue
				}
				name := fmt.Sprintf("%s-%s", internalHost.Name, rb.Name)
				for _, rule := range rules {
					rule.HTTP.Paths = append(rule.HTTP.Paths,
						networkingv1.HTTPIngressPath{
							Path:     rb.Backend.IngressPath,
							PathType: &pathType,
							Backend: networkingv1.IngressBackend{
								Service: &networkingv1.IngressServiceBackend{
									Name: name,
									Port: networkingv1.ServiceBackendPort{
										Name: "server",
									},
								},
							},
						},
					)
				}
			}

			memoizedRules := r.getMemoizedIngress().Rules
			ingress.Spec.Rules = make([]networkingv1.IngressRule, len(memoizedRules), len(memoizedRules)+len(rules))
			copy(ingress.Spec.Rules, memoizedRules)
			ingress.Spec.Rules = append(ingress.Spec.Rules, rules...)

			memoizedTLS := r.getMemoizedIngress().TLS
			ingress.Spec.TLS = make([]networkingv1.IngressTLS, len(memoizedTLS))
			copy(ingress.Spec.TLS, memoizedTLS)

			if internalHost.Spec.Routing.Scheme == "https" {
				tlsSecrets := secrets.Filter(func(s corev1.Secret) bool { return s.Type == corev1.SecretTypeTLS })
				if len(tlsSecrets) > 0 {
					ingress.Spec.TLS = append(ingress.Spec.TLS, networkingv1.IngressTLS{
						Hosts:      internalHost.Spec.Routing.Domains,
						SecretName: tlsSecrets[0].Name,
					})
				} else if issuer, ok := internalHost.Annotations["cert-manager.io/cluster-issuer"]; ok && issuer != "" {
					ingress.Spec.TLS = append(ingress.Spec.TLS, networkingv1.IngressTLS{
						Hosts:      internalHost.Spec.Routing.Domains,
						SecretName: internalHost.Name + "-tls",
					})
				} else if issuer, ok := internalHost.Annotations["cert-manager.io/issuer"]; ok && issuer != "" {
					ingress.Spec.TLS = append(ingress.Spec.TLS, networkingv1.IngressTLS{
						Hosts:      internalHost.Spec.Routing.Domains,
						SecretName: internalHost.Name + "-tls",
					})
				}
			}

			return ctrl.SetControllerReference(internalHost, ingress, r.Scheme)
		},
	)

	// The caller reports err (see fail in Reconcile).
	if err != nil {
		return controllerutil.OperationResultNone, err
	}

	if len(ingress.Status.LoadBalancer.Ingress) > 0 {
		var addresses strings.Builder
		separator := ""
		for _, ing := range ingress.Status.LoadBalancer.Ingress {
			if ing.IP != "" {
				addresses.WriteString(separator)
				addresses.WriteString(ing.IP)
				separator = ","
			} else if ing.Hostname != "" {
				addresses.WriteString(separator)
				addresses.WriteString(ing.Hostname)
				separator = ","
			}
		}
		internalHost.Status.Attributes["ingress"] = addresses.String()
	}

	return op, nil
}

// createOrUpdateHTTPRoute is the Gateway API counterpart to createOrUpdateIngress.
// It produces an HTTPRoute attached to platform-provisioned Gateway(s), with the
// same routing surface as the Ingress builder: a catch-all "/" route to the
// host-manager Service and one route per resolved backend mounted at its
// IngressPath. TLS is intentionally not handled here - HTTPRoute does not
// terminate TLS; that is the Gateway listener's responsibility.
//
// ParentRefs precedence (CR override > chart default):
//  1. KDexInternalHost.Spec.Routing.ParentRefs when non-empty
//  2. BackendDefault.HttpRoute.ParentRefs from the controller's loaded
//     configuration (chart-supplied via /config.yaml)
//
// When neither is set, the HTTPRoute is created without parentRefs; the route
// will be orphaned and the Gateway API status will surface the misconfiguration
// rather than reconciliation failing here.
func (r *KDexInternalHostReconciler) createOrUpdateHTTPRoute(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	backends []resolvedBackend,
) (controllerutil.OperationResult, error) {
	httpRoute := &gatewayv1.HTTPRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:      internalHost.Name,
			Namespace: internalHost.Namespace,
		},
	}

	op, err := ctrl.CreateOrUpdate(
		ctx,
		r.Client,
		httpRoute,
		func() error {
			if httpRoute.Annotations == nil {
				httpRoute.Annotations = make(map[string]string)
			}
			maps.Copy(httpRoute.Annotations, internalHost.Annotations)
			if httpRoute.Labels == nil {
				httpRoute.Labels = make(map[string]string)
			}
			maps.Copy(httpRoute.Labels, internalHost.Labels)

			if httpRoute.CreationTimestamp.IsZero() {
				httpRoute.Labels["kdex.dev/httproute"] = httpRoute.Name
				httpRoute.Spec = *r.getMemoizedHTTPRoute().DeepCopy()
			}

			// Hostnames mirror routing.domains 1:1. The Routing.Scheme field is
			// not consulted here - Gateway API hostnames are scheme-agnostic;
			// the listener on the parent Gateway determines TLS/HTTP.
			hostnames := make([]gatewayv1.Hostname, len(internalHost.Spec.Routing.Domains))
			for i, domain := range internalHost.Spec.Routing.Domains {
				hostnames[i] = gatewayv1.Hostname(domain)
			}
			httpRoute.Spec.Hostnames = hostnames

			// ParentRefs: CR-level override beats chart default.
			if len(internalHost.Spec.Routing.ParentRefs) > 0 {
				httpRoute.Spec.ParentRefs = internalHost.Spec.Routing.ParentRefs
			} else {
				httpRoute.Spec.ParentRefs = r.getMemoizedHTTPRoute().ParentRefs
			}

			pathPrefix := gatewayv1.PathMatchPathPrefix
			controllerServiceName := gatewayv1.ObjectName(r.ServiceName)
			// gatewayv1.PortNumber is a type alias for int32 in gateway-api
			// v1.5.0, so r.Port (int32) and r.backendServicePort()'s return
			// value are directly usable as *gatewayv1.PortNumber without
			// explicit conversion.
			controllerPort := r.Port
			backendPort := r.backendServicePort()
			rootPath := "/"

			// Per-backend rules come first so the controller-runtime serialized
			// rule order matches user expectations (most specific paths first).
			// Gateway API also tie-breaks identical PathPrefix matches by rule
			// order, so this is the safe ordering for paths like "/-/app" vs "/".
			rules := make([]gatewayv1.HTTPRouteRule, 0, 1+len(backends))

			for _, rb := range backends {
				// Defence in depth: Reconcile already drops these (#187).
				if rb.Backend.IngressPath == "" {
					continue
				}
				backendName := gatewayv1.ObjectName(fmt.Sprintf("%s-%s", internalHost.Name, rb.Name))
				path := rb.Backend.IngressPath
				rules = append(rules, gatewayv1.HTTPRouteRule{
					Matches: []gatewayv1.HTTPRouteMatch{
						{
							Path: &gatewayv1.HTTPPathMatch{
								Type:  &pathPrefix,
								Value: &path,
							},
						},
					},
					BackendRefs: []gatewayv1.HTTPBackendRef{
						{
							BackendRef: gatewayv1.BackendRef{
								BackendObjectReference: gatewayv1.BackendObjectReference{
									Name: backendName,
									Port: &backendPort,
								},
							},
						},
					},
				})
			}

			// Catch-all "/" → controller service. Last so backend-specific
			// prefixes win on ties.
			rules = append(rules, gatewayv1.HTTPRouteRule{
				Matches: []gatewayv1.HTTPRouteMatch{
					{
						Path: &gatewayv1.HTTPPathMatch{
							Type:  &pathPrefix,
							Value: &rootPath,
						},
					},
				},
				BackendRefs: []gatewayv1.HTTPBackendRef{
					{
						BackendRef: gatewayv1.BackendRef{
							BackendObjectReference: gatewayv1.BackendObjectReference{
								Name: controllerServiceName,
								Port: &controllerPort,
							},
						},
					},
				},
			})

			// Prepend memoized system rules (BackendDefault.HttpRoute.Rules)
			// the same way the Ingress builder treats memoized rules.
			memoizedRules := r.getMemoizedHTTPRoute().Rules
			httpRoute.Spec.Rules = make([]gatewayv1.HTTPRouteRule, len(memoizedRules), len(memoizedRules)+len(rules))
			copy(httpRoute.Spec.Rules, memoizedRules)
			httpRoute.Spec.Rules = append(httpRoute.Spec.Rules, rules...)

			return ctrl.SetControllerReference(internalHost, httpRoute, r.Scheme)
		},
	)

	// The caller reports err (see fail in Reconcile).
	if err != nil {
		return controllerutil.OperationResultNone, err
	}

	// Surface the attached parents in Status.Attributes["httproute"] - mirrors
	// the "ingress" attribute used by the Ingress branch (which records LB IPs).
	// For HTTPRoute the analogous human-readable signal is which Gateway(s)
	// accepted the route.
	if len(httpRoute.Status.Parents) > 0 {
		var parents strings.Builder
		separator := ""
		for _, p := range httpRoute.Status.Parents {
			parents.WriteString(separator)
			if p.ParentRef.Namespace != nil {
				parents.WriteString(string(*p.ParentRef.Namespace))
				parents.WriteByte('/')
			}
			parents.WriteString(string(p.ParentRef.Name))
			separator = ","
		}
		internalHost.Status.Attributes["httproute"] = parents.String()
	}

	return op, nil
}

func (r *KDexInternalHostReconciler) createOrUpdateBackendDeployment(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	name string,
	resolvedBackend resolvedBackend,
	secrets kdexv1alpha1.Secrets,
) (*appsv1.Deployment, error) {
	deployment := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: internalHost.Namespace,
		},
	}

	// A backend must not run as a ServiceAccount whose rights it must never
	// hold (config.backendDefault.deployment is operator-set, but a template
	// naming host-manager's account would hand it host-manager's token).
	if sa := r.getMemoizedBackendDeployment().Template.Spec.ServiceAccountName; reservedServiceAccountIn(
		ctx, r.Client, internalHost.Namespace, sa, r.HostManagerServiceAccount, r.DeployerServiceAccount,
	) {
		return nil, r.returnDegraged(internalHost, errors.New(
			reservedServiceAccountMessage("a backend", "backendDefault.deployment spec.template.spec.serviceAccountName", sa)))
	}

	// A conflict means the informer cache had not yet seen the Deployment's
	// latest resourceVersion: the Deployment controller writes it too, and on
	// rsi-dev the packages Deployment's update conflicted while it rolled.
	// There is no in-place retry: CreateOrUpdate reads the same informer
	// cache, which serves the same stale object for the ~40 ms a retry
	// would last. The caller requeues it (see fail in Reconcile), and the
	// next pass reads a cache that has caught up. See
	// kdex-tech/host-manager#327.
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, deployment, func() error {
		// Object-level annotations + labels: set from host on first create only.
		// These are owner-side metadata; chart template changes don't carry them.
		if deployment.CreationTimestamp.IsZero() {
			deployment.Annotations = make(map[string]string)
			maps.Copy(deployment.Annotations, internalHost.Annotations)
			deployment.Labels = make(map[string]string)
			maps.Copy(deployment.Labels, internalHost.Labels)

			deployment.Labels["kdex.dev/type"] = internal.BACKEND
			deployment.Labels["kdex.dev/backend"] = resolvedBackend.Name
			deployment.Labels["kdex.dev/host"] = internalHost.Name
			deployment.Labels["kdex.dev/kind"] = resolvedBackend.Kind
		}

		// Always rebuild Spec from the memoized backend template so chart
		// template changes (securityContext, ports, volumes, etc.)
		// propagate to existing Deployments. Selector is immutable
		// post-create — preserve the existing one verbatim. Per-reconcile
		// overrides apply below on top of the fresh template.
		// See kdex-tech/host-manager#17.
		existingSelector := deployment.Spec.Selector
		deployment.Spec = *r.getMemoizedBackendDeployment().DeepCopy()
		if existingSelector != nil {
			deployment.Spec.Selector = existingSelector
		} else {
			if deployment.Spec.Selector == nil {
				deployment.Spec.Selector = &metav1.LabelSelector{}
			}
			if deployment.Spec.Selector.MatchLabels == nil {
				deployment.Spec.Selector.MatchLabels = map[string]string{}
			}
			deployment.Spec.Selector.MatchLabels["kdex.dev/type"] = internal.BACKEND
			deployment.Spec.Selector.MatchLabels["kdex.dev/backend"] = resolvedBackend.Name
			deployment.Spec.Selector.MatchLabels["kdex.dev/host"] = internalHost.Name
			deployment.Spec.Selector.MatchLabels["kdex.dev/kind"] = resolvedBackend.Kind
		}

		// Pod-template labels must match the selector. Idempotent to set
		// every reconcile — the selector labels themselves never change
		// post-create even though the Selector is preserved above.
		if deployment.Spec.Template.Labels == nil {
			deployment.Spec.Template.Labels = map[string]string{}
		}
		deployment.Spec.Template.Labels["kdex.dev/type"] = internal.BACKEND
		deployment.Spec.Template.Labels["kdex.dev/backend"] = resolvedBackend.Name
		deployment.Spec.Template.Labels["kdex.dev/host"] = internalHost.Name
		deployment.Spec.Template.Labels["kdex.dev/kind"] = resolvedBackend.Kind

		deployment.Spec.Template.Spec.Containers[0].Name = "backend"

		// A backend serves static assets; it never calls the API server.
		deployment.Spec.Template.Spec.AutomountServiceAccountToken = ptr.To(false)

		// Rebuild env, imagePullSecrets, volumes, and volumeMounts from scratch
		// each reconcile so removals in the desired spec propagate to the live
		// Deployment and so per-reconcile entries can't accumulate. Start from
		// the memoized template defaults (POD_NAME/POD_NAMESPACE/POD_IP env,
		// the scratch volume + mount) so those baseline entries are preserved.
		defaultSpec := r.getMemoizedBackendDeployment().DeepCopy().Template.Spec

		var defaultContainerEnv []corev1.EnvVar
		var defaultContainerMounts []corev1.VolumeMount
		if len(defaultSpec.Containers) > 0 {
			defaultContainerEnv = defaultSpec.Containers[0].Env
			defaultContainerMounts = defaultSpec.Containers[0].VolumeMounts
		}

		env := append([]corev1.EnvVar{}, defaultContainerEnv...)
		env = append(env, resolvedBackend.Backend.Env...)
		env = append(env, corev1.EnvVar{
			Name:  "PATH_PREFIX",
			Value: resolvedBackend.Backend.IngressPath,
		})
		deployment.Spec.Template.Spec.Containers[0].Env = env

		dockerSecrets := secrets.Filter(func(s corev1.Secret) bool { return s.Type == corev1.SecretTypeDockerConfigJson })
		imagePullSecretRefs := make([]corev1.LocalObjectReference, 0, len(dockerSecrets))
		for _, sec := range dockerSecrets {
			imagePullSecretRefs = append(imagePullSecretRefs, corev1.LocalObjectReference{Name: sec.Name})
		}
		deployment.Spec.Template.Spec.ImagePullSecrets = imagePullSecretRefs

		if resolvedBackend.Backend.Replicas != nil {
			deployment.Spec.Replicas = resolvedBackend.Backend.Replicas
		}

		// Size() is nil-safe on the generated pointer receiver, so a > 0
		// result already implies Resources is set.
		if resolvedBackend.Backend.Resources.Size() > 0 {
			deployment.Spec.Template.Spec.Containers[0].Resources = *resolvedBackend.Backend.Resources
		}

		if resolvedBackend.Backend.ServerImage != "" {
			deployment.Spec.Template.Spec.Containers[0].Image = resolvedBackend.Backend.ServerImage
		} else {
			deployment.Spec.Template.Spec.Containers[0].Image = r.Configuration.BackendDefault.ServerImage
		}

		if resolvedBackend.Backend.ServerImagePullPolicy != "" {
			deployment.Spec.Template.Spec.Containers[0].ImagePullPolicy = resolvedBackend.Backend.ServerImagePullPolicy
		} else {
			deployment.Spec.Template.Spec.Containers[0].ImagePullPolicy = r.Configuration.BackendDefault.ServerImagePullPolicy
		}

		volumes := append([]corev1.Volume{}, defaultSpec.Volumes...)
		volumeMounts := append([]corev1.VolumeMount{}, defaultContainerMounts...)
		if resolvedBackend.Backend.StaticImage != "" {
			volumes = append(volumes, corev1.Volume{
				Name: internal.OCI_IMAGE,
				VolumeSource: corev1.VolumeSource{
					Image: &corev1.ImageVolumeSource{
						Reference:  resolvedBackend.Backend.StaticImage,
						PullPolicy: resolvedBackend.Backend.StaticImagePullPolicy,
					},
				},
			})
			volumeMounts = append(volumeMounts, corev1.VolumeMount{
				Name:      internal.OCI_IMAGE,
				MountPath: "/public",
				ReadOnly:  true,
			})
		}
		deployment.Spec.Template.Spec.Volumes = volumes
		deployment.Spec.Template.Spec.Containers[0].VolumeMounts = volumeMounts

		return ctrl.SetControllerReference(internalHost, deployment, r.Scheme)
	})

	// The caller reports err (see fail in Reconcile).
	if err != nil {
		return nil, err
	}

	return deployment, nil
}

func (r *KDexInternalHostReconciler) createOrUpdateBackendService(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	name string,
	resolvedBackend resolvedBackend,
) (controllerutil.OperationResult, error) {
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: internalHost.Namespace,
		},
	}

	op, err := ctrl.CreateOrUpdate(
		ctx,
		r.Client,
		service,
		func() error {
			if service.CreationTimestamp.IsZero() {
				service.Annotations = make(map[string]string)
				maps.Copy(service.Annotations, internalHost.Annotations)
				service.Labels = make(map[string]string)
				maps.Copy(service.Labels, internalHost.Labels)

				service.Labels["kdex.dev/type"] = internal.BACKEND
				service.Labels["kdex.dev/backend"] = resolvedBackend.Name
				service.Labels["kdex.dev/host"] = internalHost.Name
				service.Labels["kdex.dev/kind"] = resolvedBackend.Kind

				service.Spec = *r.getMemoizedService().DeepCopy()

				service.Spec.Selector = make(map[string]string)

				service.Spec.Selector["kdex.dev/type"] = internal.BACKEND
				service.Spec.Selector["kdex.dev/backend"] = resolvedBackend.Name
				service.Spec.Selector["kdex.dev/host"] = internalHost.Name
				service.Spec.Selector["kdex.dev/kind"] = resolvedBackend.Kind
			}

			return ctrl.SetControllerReference(internalHost, service, r.Scheme)
		},
	)

	// The caller reports err (see fail in Reconcile).
	if err != nil {
		return controllerutil.OperationResultNone, err
	}

	return op, nil
}

func (r *KDexInternalHostReconciler) cleanupObsoleteBackends(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	backends []resolvedBackend,
) error {
	backendNames := make(map[string]bool)
	for _, rb := range backends {
		name := fmt.Sprintf("%s-%s", internalHost.Name, rb.Name)
		backendNames[name] = true
	}

	labelSelector := client.MatchingLabels{
		"kdex.dev/type": internal.BACKEND,
		"kdex.dev/host": internalHost.Name,
	}

	// Cleanup Deployments
	deploymentList := &appsv1.DeploymentList{}
	if err := r.List(ctx, deploymentList, client.InNamespace(internalHost.Namespace), labelSelector); err != nil {
		return err
	}

	for _, deployment := range deploymentList.Items {
		if !backendNames[deployment.Name] {
			if err := r.Delete(ctx, &deployment); err != nil {
				return err
			}
			delete(internalHost.Status.Attributes, deployment.Name+".deployment")
		}
	}

	// Cleanup Services
	serviceList := &corev1.ServiceList{}
	if err := r.List(ctx, serviceList, client.InNamespace(internalHost.Namespace), labelSelector); err != nil {
		return err
	}

	for _, service := range serviceList.Items {
		if !backendNames[service.Name] {
			if err := r.Delete(ctx, &service); err != nil {
				return err
			}
		}
	}

	return nil
}

func (r *KDexInternalHostReconciler) getMemoizedBackendDeployment() *appsv1.DeploymentSpec {
	r.mu.RLock()

	if r.memoizedDeployment != nil {
		r.mu.RUnlock()
		return r.memoizedDeployment
	}

	r.mu.RUnlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	r.memoizedDeployment = r.Configuration.BackendDefault.Deployment.DeepCopy()

	return r.memoizedDeployment
}

func (r *KDexInternalHostReconciler) getMemoizedIngress() *networkingv1.IngressSpec {
	r.mu.RLock()

	if r.memoizedIngress != nil {
		r.mu.RUnlock()
		return r.memoizedIngress
	}

	r.mu.RUnlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	r.memoizedIngress = r.Configuration.BackendDefault.Ingress.DeepCopy()

	return r.memoizedIngress
}

func (r *KDexInternalHostReconciler) getMemoizedHTTPRoute() *gatewayv1.HTTPRouteSpec {
	r.mu.RLock()

	if r.memoizedHTTPRoute != nil {
		r.mu.RUnlock()
		return r.memoizedHTTPRoute
	}

	r.mu.RUnlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	r.memoizedHTTPRoute = r.Configuration.BackendDefault.HttpRoute.DeepCopy()

	return r.memoizedHTTPRoute
}

// backendServicePort returns the numeric port to address backend Services on.
// Gateway API BackendObjectReference takes a *PortNumber (no named-port support
// in v1), so we resolve from the BackendDefault.Service template: prefer the
// port named "server" (matches the Ingress builder's convention), fall back to
// the first port, default to 80 if neither is available.
func (r *KDexInternalHostReconciler) backendServicePort() gatewayv1.PortNumber {
	ports := r.Configuration.BackendDefault.Service.Ports
	for _, p := range ports {
		if p.Name == "server" {
			return p.Port
		}
	}
	if len(ports) > 0 {
		return ports[0].Port
	}
	return 80
}

// resolveAPITokenPrefix returns the white-label PASETO API token prefix for a
// host: the per-host KDexHost.spec.auth.apiToken.tokenPrefix when set, otherwise
// the NexusConfiguration framework default. Empty means no prefixing (tokens
// are emitted as bare "v4.public." PASETO strings). It is also the value
// injected into each function's PASETO_TOKEN_PREFIX env so the function's
// verifier can restore the header.
func resolveAPITokenPrefix(authSpec *kdexv1alpha1.Auth, cfg configuration.NexusConfiguration) string {
	if authSpec != nil && authSpec.APIToken != nil && authSpec.APIToken.TokenPrefix != "" {
		return authSpec.APIToken.TokenPrefix
	}
	return cfg.APIToken.TokenPrefix
}

// resolveAPITokenMaxTTL returns the host's maximum API token lifetime from
// KDexHost.spec.auth.apiToken.maxTTL, zero when unset (unbounded). A value CEL
// should have refused is an error rather than "unbounded", so a host never
// loses its bound to a bad edit. See kdex-tech/host-manager#238.
func resolveAPITokenMaxTTL(authSpec *kdexv1alpha1.Auth) (time.Duration, error) {
	if authSpec == nil || authSpec.APIToken == nil || authSpec.APIToken.MaxTTL == "" {
		return 0, nil
	}
	maxTTL, err := time.ParseDuration(authSpec.APIToken.MaxTTL)
	if err != nil {
		return 0, fmt.Errorf("spec.auth.apiToken.maxTTL: %w", err)
	}
	if maxTTL <= 0 {
		return 0, fmt.Errorf("spec.auth.apiToken.maxTTL: %s is not a positive duration", authSpec.APIToken.MaxTTL)
	}
	return maxTTL, nil
}

func (r *KDexInternalHostReconciler) getMemoizedService() *corev1.ServiceSpec {
	r.mu.RLock()

	if r.memoizedService != nil {
		r.mu.RUnlock()
		return r.memoizedService
	}

	r.mu.RUnlock()
	r.mu.Lock()
	defer r.mu.Unlock()

	r.memoizedService = r.Configuration.BackendDefault.Service.DeepCopy()

	return r.memoizedService
}

func (r *KDexInternalHostReconciler) handleInternalPackageReferences(
	ctx context.Context,
	internalHost *kdexv1alpha1.KDexInternalHost,
	uniquePackageRefs []kdexv1alpha1.PackageReference,
	secrets kdexv1alpha1.Secrets,
) (*resolvedBackend, string, bool, ctrl.Result, error) {
	log := logf.FromContext(ctx)

	// TODO: when there is no package image and the only packageRef is @kdex-tech/ui use a prebuilt image.
	// There should be a configuration that holds the default image reference.

	if internalHost.Spec.PackagesImage != "" {
		importMap, err := r.PullImportMap(ctx, internalHost.Spec.PackagesImage, secrets)
		if err != nil {
			return nil, "", true, ctrl.Result{}, fmt.Errorf("failed to pull importmap from %s: %w", internalHost.Spec.PackagesImage, err)
		}

		internalHost.Status.Attributes["packages.image"] = internalHost.Spec.PackagesImage
		internalHost.Status.Attributes["packages.importmap"] = importMap

		packagesBackend := r.createIPRBackend(internalHost, internalHost.Spec.PackagesImage)

		setPackagesReadyCondition(&internalHost.Status.Conditions, metav1.ConditionTrue, "Available", "packages image pinned via spec.packagesImage")
		return &packagesBackend, importMap, false, ctrl.Result{}, nil
	}

	internalPackageReferences := &kdexv1alpha1.KDexInternalPackageReferences{
		ObjectMeta: metav1.ObjectMeta{
			Name:      internalHost.Name,
			Namespace: internalHost.Namespace,
		},
	}

	if len(uniquePackageRefs) == 0 {
		log.V(2).Info("host has no package references")

		if err := r.Delete(ctx, internalPackageReferences); client.IgnoreNotFound(err) != nil {
			return nil, "", true, ctrl.Result{}, err
		}

		delete(internalHost.Status.Attributes, "packages.image")
		delete(internalHost.Status.Attributes, "packages.importmap")

		setPackagesReadyCondition(&internalHost.Status.Conditions, metav1.ConditionTrue, "NoPackages", "host declares no package references")
		return nil, "", false, ctrl.Result{}, nil
	}

	shouldReturn, err := r.createOrUpdatePackageReferences(ctx, internalHost, internalPackageReferences, uniquePackageRefs)
	if shouldReturn {
		return nil, "", true, ctrl.Result{}, err
	}

	if meta.IsStatusConditionFalse(internalPackageReferences.Status.Conditions, string(kdexv1alpha1.ConditionTypeReady)) {
		// Front-end packages image is (re)building or has failed. Do NOT gate
		// the host reconcile on it — surface it on the dedicated PackagesReady
		// condition, reuse the last-known image/importmap, and return
		// shouldReturn=false so the reconcile continues to register backend
		// function routes (SetHost). The caller applies the soft requeue AFTER
		// function setup. See kdex-tech/host-manager#117.
		backend, importMap, requeue := r.packagesPendingOutcome(internalHost, "Building", "packages image not available yet")
		return backend, importMap, false, requeue, nil
	}

	packagesImage := internalPackageReferences.Status.Attributes["image"]
	internalHost.Status.Attributes["packages.image"] = packagesImage

	// Pull the importmap from the OCI artifact's importmap layer
	// rather than the importmap-generator container's
	// terminationMessage (which kubelet caps at 4096 bytes — see
	// importmap_truncation_test.go for the reproducer). The packager
	// already emits a dedicated importmap layer alongside the
	// node_modules layer; PullImportMap delegates to
	// FindImportmapInLayers which picks the smallest tar+gzip layer
	// first and falls through on a missing importmap.json — both
	// behaviours covered by importmap_select_test.go.
	importMap, err := r.PullImportMap(ctx, packagesImage, secrets)
	if err != nil {
		return nil, "", true, ctrl.Result{}, fmt.Errorf("failed to pull importmap from %s: %w", packagesImage, err)
	}
	internalHost.Status.Attributes["packages.importmap"] = importMap

	packagesBackend := r.createIPRBackend(internalHost, packagesImage)

	setPackagesReadyCondition(&internalHost.Status.Conditions, metav1.ConditionTrue, "Available", "packages image built and available")
	return &packagesBackend, importMap, false, ctrl.Result{}, nil
}

// objectStatusEqual reports whether two KDexObjectStatus values are equivalent
// for the purpose of deciding whether to issue a Status().Update(). Per-condition
// LastTransitionTime is normalized out: the reconcilers pulse a transient
// "Reconciling" conditions set at the top of every pass, which bumps
// LastTransitionTime on Ready/Progressing even when the net settled status is
// unchanged. Comparing those timestamps would defeat the diff and re-introduce
// the unconditional write. Shared by the InternalHost and Page reconcilers.
// See kdex-tech/host-manager#102 and #126.
func objectStatusEqual(a, b *kdexv1alpha1.KDexObjectStatus) bool {
	ac := a.DeepCopy()
	bc := b.DeepCopy()
	for i := range ac.Conditions {
		ac.Conditions[i].LastTransitionTime = metav1.Time{}
	}
	for i := range bc.Conditions {
		bc.Conditions[i].LastTransitionTime = metav1.Time{}
	}
	return equality.Semantic.DeepEqual(ac, bc)
}

// routeCollisionConditionReason is the Degraded condition's Reason when
// setRouteCollisionCondition finds a route collision: page-vs-page, or a
// refused KDexFunction route.
// ConditionReason has no fixed enum in the CRD schema (see kdex-crds's
// conditions.go: it is a bare string type checked only against the
// Kubernetes API convention regex on Reason), so this is a controller-local
// constant rather than a new kdex-crds constant -- adding one there would
// mean a kdex-crds release for a reason string this controller alone emits.
const routeCollisionConditionReason kdexv1alpha1.ConditionReason = "RouteCollision"

// setRouteCollisionCondition surfaces the HostHandler's most recently
// detected route collisions (host.RouteCollision -- collected
// during rebuildMuxSnapshot, see internal/host/host.go and handlers.go) as
// the KDexInternalHost's Degraded condition, so an operator sees the
// authoring conflict without having to go find the Error-level host-manager
// log line (registerIfNew, internal/host/handlers.go).
//
// Call this AFTER the caller's own kdexv1alpha1.SetConditions for this
// reconcile outcome (the packagesRequeue branch or the final success branch
// in Reconcile): passing only Degraded in ConditionStatuses leaves
// Progressing/Ready untouched (SetConditions skips any "" status), so this
// call always has the last word on Degraded specifically without disturbing
// whichever Ready/Progressing state the caller just set.
//
// A collision does not fail the reconcile or block Ready: the host is still
// up and serving every route except the refused loser's page, so Ready
// continues to reflect that. Degraded is the independent, additional signal
// that something needs an operator's attention.
//
// It is the host's single Degraded computation: causes holds the ones the
// reconcile found (an empty ingressPath, #187), route collisions are added
// first, the HostHandler's unbindable page requirements last (#196), and
// setDegradedCauses renders them all into one condition.
func (r *KDexInternalHostReconciler) setRouteCollisionCondition(internalHost *kdexv1alpha1.KDexInternalHost, causes []degradedCause) {
	if collisions := r.HostHandler.RouteCollisions(); len(collisions) > 0 {
		causes = append([]degradedCause{routeCollisionCause(collisions)}, causes...)
	}
	causes = append(causes, unbindablePageCauses(r.HostHandler.UnbindablePages())...)
	setDegradedCauses(&internalHost.Status.Conditions, causes)
}

// unbindablePageConditionReason is the Degraded reason when a page's (or
// the host-level) security requirement declares a {placeholder} a page
// cannot bind, so the page denies every caller (#196).
const unbindablePageConditionReason kdexv1alpha1.ConditionReason = "UnbindablePageRequirement"

// unbindablePageCauses is one UnbindablePageRequirement cause naming each
// page with its own unbindable requirement, and the host-level requirement
// once when it is unbindable, or nil when there is neither.
func unbindablePageCauses(pages []string, hostLevel bool) []degradedCause {
	if len(pages) == 0 && !hostLevel {
		return nil
	}
	const hostLevelSummary = "the host-level security requirement declares a {placeholder} a page cannot bind, so every page without its own security denies every caller"
	names := make([]string, len(pages))
	for i, p := range pages {
		names[i] = fmt.Sprintf("page %q", p)
	}
	summary := "%d page(s) declare a security requirement with a {placeholder} a page cannot bind and deny every caller"
	switch {
	case hostLevel && len(pages) == 0:
		summary = hostLevelSummary
	case hostLevel:
		summary = hostLevelSummary + "; and " + summary
	}
	return []degradedCause{{reason: unbindablePageConditionReason, summary: summary, names: names}}
}

// emptyIngressPathConditionReason is the Degraded reason when a configured
// backend has an empty ingressPath and is skipped (#187).
const emptyIngressPathConditionReason kdexv1alpha1.ConditionReason = "EmptyIngressPath"

// multipleDegradedCausesReason is the Degraded reason when more than one
// kind of cause applies; the message names each with its own reason.
const multipleDegradedCausesReason kdexv1alpha1.ConditionReason = "Multiple"

// degradedCause is one reason the host is Degraded while it still serves.
// Its message is summary, with %d filled in by the number of names, then
// the names: sorted, at most degradedNamesCap of them, then "and N more".
// A cause with no names renders summary verbatim.
type degradedCause struct {
	reason  kdexv1alpha1.ConditionReason
	summary string
	names   []string
}

// degradedNamesCap is the most names one cause lists in the Degraded
// message; the rest are counted as "and N more".
const degradedNamesCap = 10

// degradedMessageCap bounds the whole Degraded message in bytes, far below
// the 32768 a metav1.Condition message allows, so a status write never
// fails over it.
const degradedMessageCap = 4096

// degradedNameCap bounds one name in a cause's list, in bytes, so one long
// pattern, basePath or object name cannot crowd out the rest.
const degradedNameCap = 256

// capDegradedName cuts name to at most degradedNameCap bytes on a rune
// boundary, marking the cut with "…".
func capDegradedName(name string) string {
	if len(name) <= degradedNameCap {
		return name
	}
	const ellipsis = "…"
	cut := degradedNameCap - len(ellipsis)
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + ellipsis
}

// message renders the cause.
func (c degradedCause) message() string {
	if len(c.names) == 0 {
		return c.summary
	}
	names := slices.Clone(c.names)
	slices.Sort(names)
	shown := names
	if len(shown) > degradedNamesCap {
		shown = shown[:degradedNamesCap]
	}
	capped := make([]string, len(shown))
	for i, n := range shown {
		capped[i] = capDegradedName(n)
	}
	list := strings.Join(capped, "; ")
	if more := len(names) - len(shown); more > 0 {
		list += fmt.Sprintf("; and %d more", more)
	}
	summary := c.summary
	if strings.Contains(summary, "%d") {
		summary = fmt.Sprintf(summary, len(names))
	}
	return summary + ": " + list
}

// mergeDegradedCauses folds causes that share a reason into the first of
// them (its summary, both name lists), keeping first-seen order.
func mergeDegradedCauses(causes []degradedCause) []degradedCause {
	merged := make([]degradedCause, 0, len(causes))
	for _, c := range causes {
		i := slices.IndexFunc(merged, func(m degradedCause) bool { return m.reason == c.reason })
		if i < 0 {
			c.names = slices.Clone(c.names)
			merged = append(merged, c)
			continue
		}
		merged[i].names = append(merged[i].names, c.names...)
	}
	return merged
}

// truncateMessage cuts s to at most limit bytes on a rune boundary, marking
// the cut.
func truncateMessage(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	const marker = " ...(truncated)"
	cut := limit - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// setDegradedCauses writes only Degraded (Ready and Progressing are left as
// the caller set them): False with no causes; with one, its reason and
// message; with several, reason Multiple and every cause as
// "<reason>: <message>", joined by " | ". Causes sharing a reason are merged
// first. The message is capped at degradedMessageCap bytes, and with several
// causes each gets an equal share of that budget, so every reason label and
// summary stays visible however long another cause's names are.
func setDegradedCauses(conditions *[]metav1.Condition, causes []degradedCause) {
	if len(causes) == 0 {
		kdexv1alpha1.SetConditions(
			conditions,
			kdexv1alpha1.ConditionStatuses{Degraded: metav1.ConditionFalse},
			kdexv1alpha1.ConditionReasonReconcileSuccess,
			"no route collisions or misconfigured backends",
		)
		return
	}

	const separator = " | "
	causes = mergeDegradedCauses(causes)
	reason, message := causes[0].reason, causes[0].message()
	if len(causes) > 1 {
		reason = multipleDegradedCausesReason
		share := (degradedMessageCap - len(separator)*(len(causes)-1)) / len(causes)
		parts := make([]string, len(causes))
		for i, c := range causes {
			parts[i] = truncateMessage(fmt.Sprintf("%s: %s", c.reason, c.message()), share)
		}
		message = strings.Join(parts, separator)
	}
	kdexv1alpha1.SetConditions(
		conditions,
		kdexv1alpha1.ConditionStatuses{Degraded: metav1.ConditionTrue},
		reason,
		truncateMessage(message, degradedMessageCap),
	)
}

// splitEmptyIngressPaths returns the backends to deploy and route, and the
// configured ones skipped because their ingressPath is empty (#187). Only
// emptiness is checked: the CRD owns the ingressPath pattern.
func splitEmptyIngressPaths(backends []resolvedBackend, defaultServerImage string) (kept, skipped []resolvedBackend) {
	kept = make([]resolvedBackend, 0, len(backends))
	for _, rb := range backends {
		if rb.Backend.IngressPath == "" && rb.Backend.IsConfigured(defaultServerImage) {
			skipped = append(skipped, rb)
			continue
		}
		kept = append(kept, rb)
	}
	return kept, skipped
}

// emptyIngressPathCauses is one EmptyIngressPath cause naming every skipped
// backend, or nil when there are none.
func emptyIngressPathCauses(skipped []resolvedBackend) []degradedCause {
	if len(skipped) == 0 {
		return nil
	}
	return []degradedCause{{
		reason:  emptyIngressPathConditionReason,
		summary: "%d backend(s) with an image but an empty ingressPath are not routed and get no Deployment or Service",
		names:   backendLabels(skipped),
	}}
}

// backendLabels renders each backend's CR as kind/namespace/name, or
// kind/name when it is cluster-scoped.
func backendLabels(backends []resolvedBackend) []string {
	labels := make([]string, 0, len(backends))
	for _, rb := range backends {
		if rb.Namespace == "" {
			labels = append(labels, rb.Kind+"/"+rb.Name)
			continue
		}
		labels = append(labels, rb.Kind+"/"+rb.Namespace+"/"+rb.Name)
	}
	return labels
}

// formatRouteCollisions renders collisions as a single Degraded-condition
// message naming every refused pattern, the route it lost to, and the page or
// function whose registration was refused.
func formatRouteCollisions(collisions []host.RouteCollision) string {
	return routeCollisionCause(collisions).message()
}

// routeCollisionCause is the RouteCollision cause: one name per collision,
// sorted at render time, so the message does not depend on the order the
// HostHandler recorded them in.
func routeCollisionCause(collisions []host.RouteCollision) degradedCause {
	names := make([]string, 0, len(collisions))
	for _, c := range collisions {
		var b strings.Builder
		switch {
		case c.WinnerName == "":
			fmt.Fprintf(&b, "%s conflicts with an existing route", c.Pattern)
		case c.ConflictingPattern != "":
			fmt.Fprintf(&b, "%s conflicts with %s claimed by %s", c.Pattern, c.ConflictingPattern, routeOwnerLabel(c.WinnerName, c.WinnerBasePath))
		default:
			fmt.Fprintf(&b, "%s claimed by %s", c.Pattern, routeOwnerLabel(c.WinnerName, c.WinnerBasePath))
		}
		fmt.Fprintf(&b, ", refused for %s", routeOwnerLabel(c.LoserName, c.LoserBasePath))
		names = append(names, b.String())
	}
	return degradedCause{
		reason:  routeCollisionConditionReason,
		summary: "%d route collision(s) detected; each refused route is unreachable for its loser",
		names:   names,
	}
}

// routeOwnerLabel renders a RouteCollision owner as `page "x" (basePath "/x")`
// or, for a KDexFunction owner, `function "x" (basePath "/x")`.
func routeOwnerLabel(name, basePath string) string {
	if fn, ok := strings.CutPrefix(name, host.FunctionRouteOwnerPrefix); ok {
		return fmt.Sprintf("function %q (basePath %q)", fn, basePath)
	}
	return fmt.Sprintf("page %q (basePath %q)", name, basePath)
}

func (r *KDexInternalHostReconciler) returnDegraged(internalHost *kdexv1alpha1.KDexInternalHost, err error) error {
	kdexv1alpha1.SetConditions(
		&internalHost.Status.Conditions,
		kdexv1alpha1.ConditionStatuses{
			Degraded:    metav1.ConditionTrue,
			Progressing: metav1.ConditionFalse,
			Ready:       metav1.ConditionFalse,
		},
		kdexv1alpha1.ConditionReasonReconcileError,
		err.Error(),
	)

	return err
}

func (r *KDexInternalHostReconciler) PullImportMap(ctx context.Context, imageRef string, secrets kdexv1alpha1.Secrets) (string, error) {
	log := logf.FromContext(ctx)
	log.V(3).Info("[PullImportMap]", "imageRef", imageRef)

	layers, fetch, err := openImageLayers(ctx, imageRef, secrets)
	if err != nil {
		return "", err
	}

	// Defer to the tested selection algorithm (importmap_select.go).
	body, err := FindImportmapInLayers(ctx, layers, fetch)
	if err != nil {
		return "", fmt.Errorf("find importmap in %s: %w", imageRef, err)
	}
	return body, nil
}

type resolvedBackend struct {
	Backend   kdexv1alpha1.Backend
	Kind      string
	Name      string
	Namespace string
}

// warmupRequeueDelay is how soon a host reconcile that found the host
// handler still warming up (a listed utility page or page not registered
// yet) tries again, before the host has first loaded. warmupWindow bounds
// that fast retry.
//
// On a cold start the host reconcile usually runs before the utility page
// reconciles register their handlers, and it used to wait out the full
// RequeueDelay (--requeue-delay-seconds, 15 s by default): most of the
// 15-20 s before a restarted pod went ready (#325). A shorter requeue is the
// smaller of the two fixes: the other, enqueueing the host when a handler
// registers, needs a channel source from the host handler into this
// controller. The fast retry only applies until the host first loads (a
// later missing page is a change to wait out, as before), and only for
// warmupWindow since the first warm-up reconcile, so a utility page that
// never registers (a broken reference) does not keep the host reconciling
// every second for good. Each retry reads only the informer cache, and an
// unchanged status is not written.
const (
	warmupRequeueDelay = time.Second
	warmupWindow       = 2 * time.Minute
)

// warmupRequeue returns the requeue for a reconcile that found the host
// handler warming up: warmupRequeueDelay while the host has not loaded and
// less than warmupWindow has passed since this process's first warm-up
// reconcile, RequeueDelay otherwise.
func (r *KDexInternalHostReconciler) warmupRequeue() time.Duration {
	if r.HostHandler.HasHost() {
		return r.RequeueDelay
	}
	now := r.clock()
	r.warmup.mu.Lock()
	defer r.warmup.mu.Unlock()
	if r.warmup.since.IsZero() {
		r.warmup.since = now
	}
	if now.Sub(r.warmup.since) >= warmupWindow {
		return r.RequeueDelay
	}
	return min(warmupRequeueDelay, r.RequeueDelay)
}

// listedUtilityPage returns the listed internal utility page of the given
// type: the one named name (the registered handler's) when there is one, else
// the first of that type, else nil.
func listedUtilityPage(items []kdexv1alpha1.KDexInternalUtilityPage, t kdexv1alpha1.KDexUtilityPageType, name string) *kdexv1alpha1.KDexInternalUtilityPage {
	var first *kdexv1alpha1.KDexInternalUtilityPage
	for i := range items {
		if items[i].Spec.Type != t {
			continue
		}
		if name != "" && items[i].Name == name {
			return &items[i]
		}
		if first == nil {
			first = &items[i]
		}
	}
	return first
}
