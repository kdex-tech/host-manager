package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	kerrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	ctrl "sigs.k8s.io/controller-runtime"
	ctrlbuilder "sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// A Knative-served KDexFunction may get an ingress NetworkPolicy of its own
// (#333): its pods then accept traffic only from the Knative serving
// namespace (the activator, the autoscaler) and the ingress namespace (the
// gateway, when the activator is out of the path), on Knative's own ports.
// A direct call to a function pod's IP from anywhere else, including to the
// user container's port 8080 that bypasses queue-proxy, is refused where
// the cluster enforces NetworkPolicy. It is off by default.
//
// NetworkPolicies are additive: a broader allow in the namespace (an
// allow-everything-in-namespace policy, say) still admits what this one
// does not. The policy narrows only a namespace with no such allow.
//
// It does not cover the in-cluster relay: a caller that reaches the
// ingress gateway can still name the function by its Knative host. The
// token layer covers that path. Service-backed functions get no policy: the
// host does not own their backend's pods, which have direct callers of
// their own (#333 design, option D rejected).

const (
	// LabelManagedNetworkPolicy marks a NetworkPolicy this controller
	// writes, so turning the setting off finds and deletes exactly those
	// (SweepFunctionNetworkPolicies), and a policy someone else wrote under
	// the same name is never taken over.
	LabelManagedNetworkPolicy = "kdex.dev/managed-network-policy"

	// DefaultFunctionNetworkPolicyNamespaces are the namespaces admitted by
	// default: Knative serving's, and the ingress controller's (Traefik).
	DefaultFunctionNetworkPolicyNamespaces = "knative-serving,traefik"

	// DefaultFunctionNetworkPolicyPorts are the ports admitted by default:
	// queue-proxy's 8012 (HTTP/1), 8013 (h2c) and 8112 (system-internal
	// TLS), and its 9090 (autoscaler metrics) and 9091 (user metrics). They
	// are compiled into Knative, so they are a setting, not a constant.
	DefaultFunctionNetworkPolicyPorts = "8012,8013,8112,9090,9091"

	// functionPodLabel is the label the knative-deployer puts on every
	// function pod, valued with the function's name. Knative's own labels
	// would do as well; this one is KDex-scoped.
	functionPodLabel = "kdex.dev/function"

	// namespaceNameLabel is the label Kubernetes puts on every namespace,
	// valued with its name.
	namespaceNameLabel = "kubernetes.io/metadata.name"

	// functionUserContainerPort is the user container's port. Admitting it
	// would let a caller skip queue-proxy, so it is never admitted.
	functionUserContainerPort = 8080
)

// FunctionNetworkPolicy is the per-function ingress NetworkPolicy setting
// (ParseFunctionNetworkPolicy). The zero value is off.
type FunctionNetworkPolicy struct {
	Enabled    bool
	Namespaces []string
	Ports      []int32
}

// ParseFunctionNetworkPolicy parses the manager's flags: enabled, and the
// comma-separated namespaces and TCP ports to admit. Blank entries are
// skipped. It refuses no namespace or no port (a policy admitting nothing
// would black-hole the function's cold starts), a namespace that is not a
// namespace name, a port outside 1-65535, and port 8080, the user
// container's, which would let a caller skip queue-proxy. The lists are
// checked even when disabled, so a bad value fails at startup, not when
// someone turns the setting on.
func ParseFunctionNetworkPolicy(enabled bool, namespaces, ports string) (FunctionNetworkPolicy, error) {
	cfg := FunctionNetworkPolicy{Enabled: enabled}
	for ns := range strings.SplitSeq(namespaces, ",") {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return FunctionNetworkPolicy{}, fmt.Errorf("function network policy namespace %q: %s", ns, strings.Join(errs, "; "))
		}
		if !slices.Contains(cfg.Namespaces, ns) {
			cfg.Namespaces = append(cfg.Namespaces, ns)
		}
	}
	for p := range strings.SplitSeq(ports, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		port, err := strconv.ParseInt(p, 10, 32)
		if err != nil || port < 1 || port > 65535 {
			return FunctionNetworkPolicy{}, fmt.Errorf("function network policy port %q is not a TCP port", p)
		}
		if port == functionUserContainerPort {
			return FunctionNetworkPolicy{}, fmt.Errorf("function network policy port %d is the user container's, which bypasses queue-proxy", port)
		}
		if !slices.Contains(cfg.Ports, int32(port)) {
			cfg.Ports = append(cfg.Ports, int32(port))
		}
	}
	if len(cfg.Namespaces) == 0 {
		return FunctionNetworkPolicy{}, errors.New("function network policy: no namespace to admit (Knative serving's and the ingress controller's)")
	}
	if len(cfg.Ports) == 0 {
		return FunctionNetworkPolicy{}, errors.New("function network policy: no port to admit")
	}
	return cfg, nil
}

// functionNetworkPolicyName is the name of fn's NetworkPolicy.
func functionNetworkPolicyName(fn *kdexv1alpha1.KDexFunction) string {
	return fn.Name + "-ingress"
}

// errNetworkPolicyNotManaged refuses to write a NetworkPolicy that exists
// under the function's policy name but that this controller did not write.
var errNetworkPolicyNotManaged = errors.New("a NetworkPolicy of that name exists and is not managed by host-manager")

// reasonNetworkPolicyFailed is the reason of the Warning event a function
// gets when its NetworkPolicy could not be reconciled, and of the Degraded
// condition it is marked with (setNetworkPolicyCondition).
const reasonNetworkPolicyFailed = "NetworkPolicyFailed"

// networkPolicyDegradedMessage is the message of the Degraded condition a
// NetworkPolicy failure sets. It is fixed: the error's detail (an apiserver
// error naming the controller's ServiceAccount, say) stays in the Warning
// event and the log, the condition is readable by anyone who can get the
// function, and a message that changed with each retried error would rewrite
// the status on every retry.
const networkPolicyDegradedMessage = "the function's NetworkPolicy could not be reconciled; see the NetworkPolicyFailed event"

// setNetworkPolicyCondition puts the outcome of a function's NetworkPolicy
// reconcile on its conditions. It sets only Degraded, so it runs after the
// reconcile's own SetConditions, and Ready stays what the function's
// reconcile made it: a function without its policy still serves. A failure
// marks it Degraded=True, reason NetworkPolicyFailed, unless Degraded is
// already True for another reason, which it does not hide (the event and the
// log still record the policy failure). A success removes only a Degraded
// this set, as the service-backed ready path removes Degraded: another
// reason's Degraded stays. (On the origin path the pass-start reset has
// already replaced it; the removal matters on markBackendUnready's path,
// where nothing resets Degraded.)
func setNetworkPolicyCondition(conditions *[]metav1.Condition, npErr error) {
	degraded := kdexv1alpha1.GetCondition(*conditions, kdexv1alpha1.ConditionTypeDegraded)
	ours := degraded != nil && degraded.Reason == reasonNetworkPolicyFailed
	if npErr == nil {
		if ours {
			meta.RemoveStatusCondition(conditions, string(kdexv1alpha1.ConditionTypeDegraded))
		}
		return
	}
	if degraded != nil && degraded.Status == metav1.ConditionTrue && !ours {
		return
	}
	kdexv1alpha1.SetConditions(conditions,
		kdexv1alpha1.ConditionStatuses{Degraded: metav1.ConditionTrue},
		reasonNetworkPolicyFailed, networkPolicyDegradedMessage)
}

// recordNetworkPolicyFailure logs err, the failure to reconcile fn's
// NetworkPolicy, and records it on fn as a Warning event, so an operator
// sees why the policy is missing while the function itself still builds
// and deploys.
func (r *KDexFunctionReconciler) recordNetworkPolicyFailure(ctx context.Context, fn *kdexv1alpha1.KDexFunction, err error) {
	logf.FromContext(ctx).Error(err, "function network policy not reconciled; the function's own reconcile continues",
		"networkPolicy", functionNetworkPolicyName(fn))
	if r.Recorder != nil {
		r.Recorder.Eventf(fn, nil, corev1.EventTypeWarning, reasonNetworkPolicyFailed, "ReconcileNetworkPolicy",
			"function network policy %s not reconciled: %v", functionNetworkPolicyName(fn), err)
	}
}

// reconcileFunctionNetworkPolicy brings fn's ingress NetworkPolicy in line
// with the setting: when it is on, a Knative-served function (no
// spec.backend) has one, controlled by fn (so the garbage collector removes
// it with fn) and labelled LabelManagedNetworkPolicy; a service-backed
// function has none, so one made while it was Knative-served is deleted.
// When the setting is off it does nothing: the policies a previous run
// wrote are deleted once, at startup (SweepFunctionNetworkPolicies).
func (r *KDexFunctionReconciler) reconcileFunctionNetworkPolicy(ctx context.Context, fn *kdexv1alpha1.KDexFunction) error {
	cfg := r.FunctionNetworkPolicy
	if !cfg.Enabled {
		return nil
	}
	if fn.Spec.Backend != nil {
		return r.deleteFunctionNetworkPolicy(ctx, fn)
	}
	np := &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: functionNetworkPolicyName(fn), Namespace: fn.Namespace},
	}
	op, err := controllerutil.CreateOrUpdate(ctx, r.Client, np, func() error {
		if np.ResourceVersion != "" && (np.Labels[LabelManagedNetworkPolicy] != "true" || !metav1.IsControlledBy(np, fn)) {
			return errNetworkPolicyNotManaged
		}
		if np.Labels == nil {
			np.Labels = map[string]string{}
		}
		np.Labels[LabelManagedNetworkPolicy] = "true"
		np.Spec = functionNetworkPolicySpec(fn, cfg)
		return controllerutil.SetControllerReference(fn, np, r.Scheme)
	})
	if err != nil {
		return fmt.Errorf("function network policy %s/%s: %w", np.Namespace, np.Name, err)
	}
	if op != controllerutil.OperationResultNone {
		logf.FromContext(ctx).V(1).Info("function network policy written", "networkPolicy", np.Name, "operation", op)
	}
	return nil
}

// functionNetworkPolicySpec admits ingress to fn's pods from cfg's
// namespaces on cfg's TCP ports, and nothing else.
func functionNetworkPolicySpec(fn *kdexv1alpha1.KDexFunction, cfg FunctionNetworkPolicy) networkingv1.NetworkPolicySpec {
	ports := make([]networkingv1.NetworkPolicyPort, 0, len(cfg.Ports))
	for _, p := range cfg.Ports {
		protocol := corev1.ProtocolTCP
		port := intstr.FromInt32(p)
		ports = append(ports, networkingv1.NetworkPolicyPort{Protocol: &protocol, Port: &port})
	}
	return networkingv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{functionPodLabel: fn.Name}},
		PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress},
		Ingress: []networkingv1.NetworkPolicyIngressRule{{
			From: []networkingv1.NetworkPolicyPeer{{
				NamespaceSelector: &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{
					Key:      namespaceNameLabel,
					Operator: metav1.LabelSelectorOpIn,
					Values:   slices.Clone(cfg.Namespaces),
				}}},
			}},
			Ports: ports,
		}},
	}
}

// deleteFunctionNetworkPolicy deletes fn's NetworkPolicy if this controller
// wrote it for fn; a policy of that name someone else wrote is left alone.
func (r *KDexFunctionReconciler) deleteFunctionNetworkPolicy(ctx context.Context, fn *kdexv1alpha1.KDexFunction) error {
	np := &networkingv1.NetworkPolicy{}
	err := r.Get(ctx, client.ObjectKey{Namespace: fn.Namespace, Name: functionNetworkPolicyName(fn)}, np)
	if kerrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if np.Labels[LabelManagedNetworkPolicy] != "true" || !metav1.IsControlledBy(np, fn) {
		return nil
	}
	if err := r.Delete(ctx, np); client.IgnoreNotFound(err) != nil {
		return err
	}
	logf.FromContext(ctx).V(1).Info("function network policy deleted", "networkPolicy", np.Name)
	return nil
}

// setupFunctionNetworkPolicies wires the function NetworkPolicies (#333)
// into the KDexFunction controller. On, they are owned, so an edit or a
// deletion is put right. Off, no NetworkPolicy informer is started (a host
// whose Role predates the networkpolicies grant still runs), and the
// policies an earlier run wrote are deleted once, through the uncached
// reader. A sweep that fails is logged, never fatal.
func (r *KDexFunctionReconciler) setupFunctionNetworkPolicies(mgr ctrl.Manager, b *ctrlbuilder.Builder) (*ctrlbuilder.Builder, error) {
	if r.FunctionNetworkPolicy.Enabled {
		return b.Owns(&networkingv1.NetworkPolicy{}), nil
	}
	err := mgr.Add(manager.RunnableFunc(func(ctx context.Context) error {
		err := SweepFunctionNetworkPolicies(ctx, mgr.GetAPIReader(), mgr.GetClient(), r.ControllerNamespace)
		switch {
		case err == nil:
		case kerrors.IsForbidden(err):
			// A Role that predates the grant: it cannot have written any.
			logf.FromContext(ctx).V(1).Info("could not list function network policies to delete; none can have been written", "error", err)
		default:
			logf.FromContext(ctx).Error(err, "could not delete the function network policies of an earlier run")
		}
		return nil
	}))
	return b, err
}

// SweepFunctionNetworkPolicies deletes, in namespace, every NetworkPolicy
// this controller wrote for a KDexFunction (LabelManagedNetworkPolicy,
// controlled by a KDexFunction). The manager runs it once at startup when
// the setting is off, so turning it off removes the policies an earlier run
// wrote. reader should be uncached, so a manager without the setting needs
// no NetworkPolicy informer.
func SweepFunctionNetworkPolicies(ctx context.Context, reader client.Reader, writer client.Writer, namespace string) error {
	var list networkingv1.NetworkPolicyList
	if err := reader.List(ctx, &list, client.InNamespace(namespace), client.MatchingLabels{LabelManagedNetworkPolicy: "true"}); err != nil {
		return err
	}
	var errs []error
	for i := range list.Items {
		np := &list.Items[i]
		owner := metav1.GetControllerOf(np)
		if owner == nil || owner.Kind != "KDexFunction" || owner.APIVersion != kdexv1alpha1.GroupVersion.String() {
			continue
		}
		if err := writer.Delete(ctx, np); client.IgnoreNotFound(err) != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
