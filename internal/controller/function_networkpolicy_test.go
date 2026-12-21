package controller

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kdex-tech/host-manager/internal"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The flags' defaults parse to the policy design #333 settled on: off, the
// Knative and ingress namespaces, Knative's queue-proxy and autoscaler ports.
func TestParseFunctionNetworkPolicy_Defaults(t *testing.T) {
	cfg, err := ParseFunctionNetworkPolicy(false, DefaultFunctionNetworkPolicyNamespaces, DefaultFunctionNetworkPolicyPorts)
	require.NoError(t, err)
	assert.False(t, cfg.Enabled)
	assert.Equal(t, []string{"knative-serving", "traefik"}, cfg.Namespaces)
	assert.Equal(t, []int32{8012, 8013, 8112, 9090, 9091}, cfg.Ports)

	cfg, err = ParseFunctionNetworkPolicy(true, " knative-serving , ingress-nginx ,", "8012, 9090")
	require.NoError(t, err)
	assert.True(t, cfg.Enabled)
	assert.Equal(t, []string{"knative-serving", "ingress-nginx"}, cfg.Namespaces)
	assert.Equal(t, []int32{8012, 9090}, cfg.Ports)
}

// A bad setting is refused at startup rather than shipped as a policy that
// black-holes a function or opens its user container.
func TestParseFunctionNetworkPolicy_Refusals(t *testing.T) {
	for name, tc := range map[string]struct{ namespaces, ports string }{
		"the user container port 8080": {"knative-serving", "8012,8080"},
		"a port that is not a number":  {"knative-serving", "8012,http"},
		"a port out of range":          {"knative-serving", "70000"},
		"no ports":                     {"knative-serving", " , "},
		"no namespaces":                {"", "8012"},
		"a namespace that is no name":  {"Knative_Serving", "8012"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseFunctionNetworkPolicy(true, tc.namespaces, tc.ports)
			assert.Error(t, err)
		})
	}
}

var _ = Describe("KDexFunction NetworkPolicy (#333)", func() {
	ctx := context.Background()

	enabled := FunctionNetworkPolicy{
		Enabled:    true,
		Namespaces: []string{"knative-serving", "traefik"},
		Ports:      []int32{8012, 8013, 8112, 9090, 9091},
	}
	reconciler := func(cfg FunctionNetworkPolicy) *KDexFunctionReconciler {
		return &KDexFunctionReconciler{
			Client:                k8sClient,
			Scheme:                scheme.Scheme,
			ControllerNamespace:   namespace,
			FocalHost:             focalHost,
			FunctionNetworkPolicy: cfg,
		}
	}
	newFunction := func(name string, backend bool) *kdexv1alpha1.KDexFunction {
		fn := &kdexv1alpha1.KDexFunction{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			Spec: kdexv1alpha1.KDexFunctionSpec{
				HostRef: corev1.LocalObjectReference{Name: focalHost},
				API: kdexv1alpha1.API{
					BasePath: "/v1/" + name,
					Paths: map[string]kdexv1alpha1.PathItem{
						"/v1/" + name + "/find": {Get: &runtime.RawExtension{Raw: []byte("{}")}},
					},
				},
			},
		}
		if backend {
			fn.Spec.Backend = &kdexv1alpha1.FunctionBackend{
				Type:    kdexv1alpha1.FunctionBackendTypeService,
				Service: &kdexv1alpha1.ServiceBackend{Name: "svc", Port: intstr.FromInt(80)},
			}
		}
		Expect(k8sClient.Create(ctx, fn)).To(Succeed())
		return fn
	}
	policyOf := func(fn *kdexv1alpha1.KDexFunction) (*networkingv1.NetworkPolicy, error) {
		np := &networkingv1.NetworkPolicy{}
		err := k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: functionNetworkPolicyName(fn)}, np)
		return np, err
	}
	expectNoPolicy := func(fn *kdexv1alpha1.KDexFunction) {
		_, err := policyOf(fn)
		Expect(kerrors.IsNotFound(err)).To(BeTrue(), "expected no policy, got %v", err)
	}

	AfterEach(func() {
		Expect(k8sClient.DeleteAllOf(ctx, &networkingv1.NetworkPolicy{}, client.InNamespace(namespace))).To(Succeed())
		cleanupResources(namespace)
	})

	It("writes no policy when disabled", func() {
		fn := newFunction("np-off", false)
		Expect(reconciler(FunctionNetworkPolicy{}).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		expectNoPolicy(fn)
	})

	It("writes the policy for a Knative-served function, owned by it", func() {
		fn := newFunction("np-knative", false)
		Expect(reconciler(enabled).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())

		np, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())
		Expect(np.Labels).To(HaveKeyWithValue(LabelManagedNetworkPolicy, "true"))
		Expect(metav1.IsControlledBy(np, fn)).To(BeTrue(), "the KDexFunction controls it, so GC removes it")
		Expect(np.Spec.PodSelector).To(Equal(metav1.LabelSelector{
			MatchLabels: map[string]string{"kdex.dev/function": "np-knative"},
		}))
		Expect(np.Spec.PolicyTypes).To(Equal([]networkingv1.PolicyType{networkingv1.PolicyTypeIngress}))
		Expect(np.Spec.Egress).To(BeEmpty())
		Expect(np.Spec.Ingress).To(HaveLen(1))
		rule := np.Spec.Ingress[0]
		Expect(rule.From).To(Equal([]networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
				Key:      "kubernetes.io/metadata.name",
				Operator: metav1.LabelSelectorOpIn,
				Values:   []string{"knative-serving", "traefik"},
			}}},
		}}))
		var ports []int32
		for _, p := range rule.Ports {
			Expect(p.Protocol).NotTo(BeNil())
			Expect(*p.Protocol).To(Equal(corev1.ProtocolTCP))
			ports = append(ports, p.Port.IntVal)
		}
		Expect(ports).To(Equal([]int32{8012, 8013, 8112, 9090, 9091}))
		Expect(ports).NotTo(ContainElement(int32(8080)))
	})

	It("is wired into Reconcile", func() {
		fn := newFunction("np-wired", false)
		_, _ = reconciler(enabled).Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(fn)})
		_, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())
	})

	It("writes no policy for a service-backed function", func() {
		fn := newFunction("np-svc", true)
		Expect(reconciler(enabled).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		expectNoPolicy(fn)
	})

	It("deletes the policy when the function becomes service-backed", func() {
		fn := newFunction("np-tosvc", false)
		r := reconciler(enabled)
		Expect(r.reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		_, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())

		before := fn.DeepCopy()
		fn.Spec.Backend = &kdexv1alpha1.FunctionBackend{
			Type:    kdexv1alpha1.FunctionBackendTypeService,
			Service: &kdexv1alpha1.ServiceBackend{Name: "svc", Port: intstr.FromInt(80)},
		}
		// A patch, not an update: the suite's reconciler writes the
		// function's status meanwhile.
		Expect(k8sClient.Patch(ctx, fn, client.MergeFrom(before))).To(Succeed())
		Expect(r.reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		expectNoPolicy(fn)
	})

	It("follows the configured namespaces and ports, in place", func() {
		fn := newFunction("np-config", false)
		Expect(reconciler(enabled).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		before, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())

		changed := FunctionNetworkPolicy{Enabled: true, Namespaces: []string{"knative-serving", "ingress-nginx"}, Ports: []int32{8012}}
		Expect(reconciler(changed).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		after, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())
		Expect(after.UID).To(Equal(before.UID), "updated in place")
		Expect(after.Spec.Ingress[0].From[0].NamespaceSelector.MatchExpressions[0].Values).
			To(Equal([]string{"knative-serving", "ingress-nginx"}))
		Expect(after.Spec.Ingress[0].Ports).To(HaveLen(1))
		Expect(after.Spec.Ingress[0].Ports[0].Port.IntVal).To(Equal(int32(8012)))
	})

	It("never takes over a policy it does not manage", func() {
		fn := newFunction("np-foreign", false)
		foreign := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: functionNetworkPolicyName(fn), Namespace: namespace},
			Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		Expect(reconciler(enabled).reconcileFunctionNetworkPolicy(ctx, fn)).NotTo(Succeed())
		np, err := policyOf(fn)
		Expect(err).NotTo(HaveOccurred())
		Expect(np.Labels).NotTo(HaveKey(LabelManagedNetworkPolicy))
		Expect(np.OwnerReferences).To(BeEmpty())
	})

	It("deletes the policies it manages when turned off, and nothing else", func() {
		fn := newFunction("np-sweep", false)
		Expect(reconciler(enabled).reconcileFunctionNetworkPolicy(ctx, fn)).To(Succeed())
		unmanaged := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "someone-elses", Namespace: namespace},
			Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}},
		}
		Expect(k8sClient.Create(ctx, unmanaged)).To(Succeed())

		Expect(SweepFunctionNetworkPolicies(ctx, k8sClient, k8sClient, namespace)).To(Succeed())
		expectNoPolicy(fn)
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(unmanaged), &networkingv1.NetworkPolicy{})).To(Succeed())
	})
})

// A NetworkPolicy failure (a foreign <fn>-ingress policy, a Role that
// predates the grant, a GC race) must not stop the function's build and
// deploy: Reconcile records it, carries on, and returns the error after
// dispatch so it is retried (quad a2568a6..6f23c55, integrity should-fix 1).
// It runs in a namespace of its own, which the suite's reconciler skips, so
// only the reconciler under test writes the function's status.
var _ = Describe("KDexFunction NetworkPolicy failure (#333)", func() {
	ctx := context.Background()
	const ns = "np-progress"

	BeforeEach(func() {
		err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
		if !kerrors.IsAlreadyExists(err) {
			Expect(err).NotTo(HaveOccurred())
		}
	})

	It("does not block the function's reconcile, records it, and leaves the foreign policy alone", func() {
		fn := &kdexv1alpha1.KDexFunction{
			ObjectMeta: metav1.ObjectMeta{Name: "np-blocked", Namespace: ns},
			Spec: kdexv1alpha1.KDexFunctionSpec{
				HostRef: corev1.LocalObjectReference{Name: focalHost},
				API: kdexv1alpha1.API{
					BasePath: "/v1/np-blocked",
					Paths: map[string]kdexv1alpha1.PathItem{
						"/v1/np-blocked/find": {Get: &runtime.RawExtension{Raw: []byte("{}")}},
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, fn)).To(Succeed())
		foreign := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: functionNetworkPolicyName(fn), Namespace: ns},
			Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, foreign))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, fn))).To(Succeed())
		})

		recorder := events.NewFakeRecorder(10)
		r := &KDexFunctionReconciler{
			Client:              k8sClient,
			Scheme:              scheme.Scheme,
			ControllerNamespace: ns,
			FocalHost:           focalHost,
			Recorder:            recorder,
			FunctionNetworkPolicy: FunctionNetworkPolicy{
				Enabled: true, Namespaces: []string{"knative-serving", "traefik"}, Ports: []int32{8012},
			},
		}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(fn)})
		Expect(err).To(MatchError(errNetworkPolicyNotManaged), "the policy failure is returned, so it is retried")

		fetched := &kdexv1alpha1.KDexFunction{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fn), fetched)).To(Succeed())
		Expect(fetched.Status.ObservedGeneration).To(Equal(fetched.Generation),
			"the reconcile went on past the policy to the function's own state machine")
		Expect(fetched.Status.Conditions).NotTo(BeEmpty())

		Expect(recorder.Events).To(Receive(And(
			ContainSubstring("Warning"), ContainSubstring("NetworkPolicyFailed"))))

		np := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), np)).To(Succeed())
		Expect(np.Labels).NotTo(HaveKey(LabelManagedNetworkPolicy))
		Expect(np.OwnerReferences).To(BeEmpty())
		Expect(np.Spec).To(Equal(foreign.Spec))
	})

	// The failure is on the function's status too, as Degraded=True with
	// reason NetworkPolicyFailed, and Ready stays what the function's own
	// reconcile made it: the function still serves. Once the policy can be
	// written, the next reconcile writes it and Degraded clears.
	It("marks the function Degraded without touching Ready, and clears it once the policy is written", func() {
		addOrUpdateInternalHost(ctx, k8sClient, kdexv1alpha1.KDexInternalHost{
			ObjectMeta: metav1.ObjectMeta{Name: focalHost, Namespace: ns},
			Spec: kdexv1alpha1.KDexInternalHostSpec{KDexHostSpec: kdexv1alpha1.KDexHostSpec{
				BrandName: "KDex Tech", Organization: "KDex Tech Inc.",
				ModulePolicy: kdexv1alpha1.LooseModulePolicy,
				Routing:      kdexv1alpha1.Routing{Domains: []string{"np.kdex.dev"}},
			}},
		})
		adaptor := &kdexv1alpha1.KDexClusterFaaSAdaptor{
			ObjectMeta: metav1.ObjectMeta{
				Name:   "np-degraded-faas-adaptor",
				Labels: map[string]string{internal.LABEL_DEFAULT: "true"},
			},
			Spec: kdexv1alpha1.KDexFaaSAdaptorSpec{
				Builders: []kdexv1alpha1.Builder{{
					Languages: []string{"go"}, Name: "tiny",
					BuilderRef: kdexv1alpha1.KDexObjectReference{Kind: "ClusterBuilder", Name: "tiny"},
				}},
				DefaultBuilderGenerator: "tiny/go",
				Deployer:                kdexv1alpha1.Deployer{Image: "deployer"},
				Generators:              []kdexv1alpha1.Generator{{Language: "go", Image: "go"}},
				Provider:                "knative",
			},
		}
		Expect(k8sClient.Create(ctx, adaptor)).To(Succeed())
		fn := &kdexv1alpha1.KDexFunction{
			ObjectMeta: metav1.ObjectMeta{Name: "np-degraded", Namespace: ns},
			Spec: kdexv1alpha1.KDexFunctionSpec{
				HostRef: corev1.LocalObjectReference{Name: focalHost},
				API: kdexv1alpha1.API{
					BasePath: "/v1/np-degraded",
					Paths: map[string]kdexv1alpha1.PathItem{
						"/v1/np-degraded/find": {Get: &runtime.RawExtension{Raw: []byte("{}")}},
					},
				},
			},
		}
		Expect(k8sClient.Create(ctx, fn)).To(Succeed())
		foreign := &networkingv1.NetworkPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: functionNetworkPolicyName(fn), Namespace: ns},
			Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{}},
		}
		Expect(k8sClient.Create(ctx, foreign)).To(Succeed())
		DeferCleanup(func() {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, foreign))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, fn))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, adaptor))).To(Succeed())
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx,
				&kdexv1alpha1.KDexInternalHost{ObjectMeta: metav1.ObjectMeta{Name: focalHost, Namespace: ns}}))).To(Succeed())
		})

		r := &KDexFunctionReconciler{
			Client:              k8sClient,
			Scheme:              scheme.Scheme,
			ControllerNamespace: ns,
			FocalHost:           focalHost,
			Recorder:            events.NewFakeRecorder(10),
			FunctionNetworkPolicy: FunctionNetworkPolicy{
				Enabled: true, Namespaces: []string{"knative-serving", "traefik"}, Ports: []int32{8012},
			},
		}
		req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(fn)}
		_, err := r.Reconcile(ctx, req)
		Expect(err).To(MatchError(errNetworkPolicyNotManaged))

		fetched := &kdexv1alpha1.KDexFunction{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fn), fetched)).To(Succeed())
		Expect(fetched.Status.State).To(Equal(kdexv1alpha1.KDexFunctionStateOpenAPIValid),
			"precondition: the function's own reconcile ran (handlePending)")
		degraded := kdexv1alpha1.GetCondition(fetched.Status.Conditions, kdexv1alpha1.ConditionTypeDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Status).To(Equal(metav1.ConditionTrue))
		Expect(degraded.Reason).To(Equal(reasonNetworkPolicyFailed))
		Expect(degraded.Message).To(ContainSubstring(functionNetworkPolicyName(fn)))
		Expect(degraded.Message).To(ContainSubstring(errNetworkPolicyNotManaged.Error()))
		ready := kdexv1alpha1.GetCondition(fetched.Status.Conditions, kdexv1alpha1.ConditionTypeReady)
		Expect(ready).NotTo(BeNil())
		Expect(ready.Reason).To(Equal(string(kdexv1alpha1.ConditionReasonReconciling)),
			"Ready is the dispatch's, not the policy failure's")
		Expect(ready.Message).To(Equal(fetched.Status.Detail))

		// The foreign policy goes; a spec edit takes the function back
		// through handlePending, so the second pass is the same dispatch.
		Expect(k8sClient.Delete(ctx, foreign)).To(Succeed())
		before := fetched.DeepCopy()
		fetched.Spec.API.Paths["/v1/np-degraded/list"] = kdexv1alpha1.PathItem{Get: &runtime.RawExtension{Raw: []byte("{}")}}
		Expect(k8sClient.Patch(ctx, fetched, client.MergeFrom(before))).To(Succeed())

		_, err = r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		np := &networkingv1.NetworkPolicy{}
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(foreign), np)).To(Succeed())
		Expect(np.Labels).To(HaveKeyWithValue(LabelManagedNetworkPolicy, "true"), "ours, this time")

		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(fn), fetched)).To(Succeed())
		degraded = kdexv1alpha1.GetCondition(fetched.Status.Conditions, kdexv1alpha1.ConditionTypeDegraded)
		Expect(degraded).NotTo(BeNil())
		Expect(degraded.Status).To(Equal(metav1.ConditionFalse))
		Expect(degraded.Reason).NotTo(Equal(reasonNetworkPolicyFailed))
	})
})

// setNetworkPolicyCondition has the last word on Degraded for a policy
// failure, but never hides or clears a Degraded another failure set.
func TestSetNetworkPolicyCondition(t *testing.T) {
	failure := errors.New("a NetworkPolicy of that name exists")
	degradedOf := func(conds []metav1.Condition) *metav1.Condition {
		return kdexv1alpha1.GetCondition(conds, kdexv1alpha1.ConditionTypeDegraded)
	}
	set := func(status metav1.ConditionStatus, reason kdexv1alpha1.ConditionReason) []metav1.Condition {
		var conds []metav1.Condition
		kdexv1alpha1.SetConditions(&conds, kdexv1alpha1.ConditionStatuses{
			Degraded: status, Progressing: metav1.ConditionFalse, Ready: metav1.ConditionTrue,
		}, reason, "the dispatch's")
		return conds
	}

	t.Run("a failure on a healthy function marks it Degraded, Ready untouched", func(t *testing.T) {
		conds := set(metav1.ConditionFalse, kdexv1alpha1.ConditionReasonReconcileSuccess)
		setNetworkPolicyCondition(&conds, failure)
		d := degradedOf(conds)
		require.NotNil(t, d)
		assert.Equal(t, metav1.ConditionTrue, d.Status)
		assert.Equal(t, reasonNetworkPolicyFailed, d.Reason)
		assert.Contains(t, d.Message, failure.Error())
		ready := kdexv1alpha1.GetCondition(conds, kdexv1alpha1.ConditionTypeReady)
		assert.Equal(t, metav1.ConditionTrue, ready.Status)
		assert.Equal(t, string(kdexv1alpha1.ConditionReasonReconcileSuccess), ready.Reason)
	})

	t.Run("a failure does not hide another Degraded", func(t *testing.T) {
		conds := set(metav1.ConditionTrue, kdexv1alpha1.ConditionReasonReconcileError)
		setNetworkPolicyCondition(&conds, failure)
		assert.Equal(t, string(kdexv1alpha1.ConditionReasonReconcileError), degradedOf(conds).Reason)
	})

	t.Run("success clears only its own Degraded", func(t *testing.T) {
		conds := set(metav1.ConditionFalse, kdexv1alpha1.ConditionReasonReconcileSuccess)
		setNetworkPolicyCondition(&conds, failure)
		setNetworkPolicyCondition(&conds, nil)
		assert.Equal(t, metav1.ConditionFalse, degradedOf(conds).Status)
		assert.Equal(t, string(kdexv1alpha1.ConditionReasonReconcileSuccess), degradedOf(conds).Reason)

		other := set(metav1.ConditionTrue, kdexv1alpha1.ConditionReasonReconcileError)
		setNetworkPolicyCondition(&other, nil)
		assert.Equal(t, metav1.ConditionTrue, degradedOf(other).Status, "another failure's Degraded stays")
	})

	t.Run("a long error is truncated", func(t *testing.T) {
		conds := set(metav1.ConditionFalse, kdexv1alpha1.ConditionReasonReconcileSuccess)
		setNetworkPolicyCondition(&conds, errors.New(strings.Repeat("é", 4096)))
		msg := degradedOf(conds).Message
		assert.LessOrEqual(t, len(msg), networkPolicyMessageLimit+len("…"))
		assert.True(t, utf8.ValidString(msg))
	})
}
