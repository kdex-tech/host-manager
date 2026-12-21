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

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.

	"go.uber.org/zap/zapcore"
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8s_runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"kdex.dev/crds/configuration"
	kdexlog "kdex.dev/crds/log"
	ctrl "sigs.k8s.io/controller-runtime"
	crcache "sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"
	"sigs.k8s.io/controller-runtime/pkg/config"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/kdex-tech/host-manager/internal"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/controller"
	"github.com/kdex-tech/host-manager/internal/host"
	"github.com/kdex-tech/host-manager/internal/web/server"

	_ "net/http/pprof"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = k8s_runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(appsv1.AddToScheme(scheme))
	utilruntime.Must(corev1.AddToScheme(scheme))
	utilruntime.Must(kdexv1alpha1.AddToScheme(scheme))
	utilruntime.Must(gatewayv1.Install(scheme))
	utilruntime.Must(configuration.AddToScheme(scheme))
	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	start := time.Now()

	var cacheAddr string
	var configFile string
	var focalHost string
	namedLogLevels := make(kdexlog.NamedLogLevelPairs)
	var pageDenialMode string
	var pprofAddr string
	var requeueDelaySeconds int
	var serviceName string
	var webserverAddr string

	var enableHTTP2 bool
	var metricsAddr string
	var metricsCertKey, metricsCertName, metricsCertPath string
	var probeAddr string
	var proxyDialTimeout time.Duration
	var proxyResponseHeaderTimeout time.Duration
	var proxyIdleConnTimeout time.Duration
	var readinessTimeout time.Duration
	var shutdownDrain time.Duration
	var refreshGraceWindow time.Duration
	var serverReadHeaderTimeout time.Duration
	var serverReadTimeout time.Duration
	var serverWriteTimeout time.Duration
	var serverIdleTimeout time.Duration
	var serverStreamStallTimeout time.Duration
	var secureMetrics bool
	var tlsOpts []func(*tls.Config)
	var webhookCertKey, webhookCertName, webhookCertPath string
	var referenceNamespacesFlag string
	var functionNetworkPolicy bool
	var functionNetworkPolicyNamespaces, functionNetworkPolicyPorts string

	flag.StringVar(&cacheAddr, "cache-address", os.Getenv("CACHE_ADDRESS"), "The address of the Redis/Valkey cache. "+
		"Or set CACHE_ADDRESS env var.")
	flag.StringVar(&configFile, "config-file", "/config.yaml", "The path to a configuration yaml file.")
	flag.StringVar(&focalHost, "focal-host", "", "The name of a KDexHost resource to focus the controller instance's "+
		"attention on.")
	flag.StringVar(&referenceNamespacesFlag, "reference-namespaces", "", "Comma-separated namespaces, besides the "+
		"controller's own, in which the focal host's resources may reference namespaced objects (the KDexHost's "+
		"spec.referenceNamespaces). The manager caches and watches only these namespaces.")
	flag.Var(&namedLogLevels, "named-log-level", "Specify a named log level pair (format: NAME=LEVEL) (can be used "+
		"multiple times). Or set NAMED_LOG_LEVELS env var with space delimited pairs with the same format.")
	flag.StringVar(&pprofAddr, "pprof-bind-address", os.Getenv("PPROF_BIND_ADDRESS"), "The address the pprof endpoint "+
		"binds to. If not set, the pprof endpoint is disabled. Or set PPROF_BIND_ADDRESS env var.")
	flag.IntVar(&requeueDelaySeconds, "requeue-delay-seconds", 15, "Set the delay for requeuing reconciliation loops")
	flag.StringVar(&serviceName, "service-name", "", "The name of the controller service so it can self configure an "+
		"ingress/httproute with itself as backend.")
	flag.StringVar(&webserverAddr, "webserver-bind-address", ":8090", "The address the webserver binds to.")

	flag.DurationVar(&proxyDialTimeout, "proxy-dial-timeout", 5*time.Second,
		"Connection-establishment timeout for the KDexFunction reverse-proxy transport.")
	flag.DurationVar(&proxyResponseHeaderTimeout, "proxy-response-header-timeout", 60*time.Second,
		"Wait for the backend's response headers before failing. Default covers a typical Knative "+
			"scale-from-zero cold start (gRPC + cloudsqlconn + OTel); bump higher for heavier functions.")
	flag.DurationVar(&proxyIdleConnTimeout, "proxy-idle-conn-timeout", 90*time.Second,
		"How long an unused keep-alive connection lingers in the proxy transport's pool.")

	flag.DurationVar(&readinessTimeout, "readiness-timeout", 2*time.Minute,
		"How long a starting pod reports not-ready while its host loads. It turns ready as soon as "+
			"the host has loaded and its routes have settled (no rebuild pending), or once this has "+
			"passed regardless, so a host that cannot load never holds a rollout. 0 reports ready at once.")

	flag.DurationVar(&shutdownDrain, "shutdown-drain", 5*time.Second,
		"On SIGTERM, keep serving this long before closing the web listener, so the load balancer "+
			"and ingress stop routing to the pod first. The whole SIGTERM sequence takes up to this "+
			"+ 5s (web stop) + 10s (manager stop); keep it under the pod's "+
			"terminationGracePeriodSeconds (chart value, 30s by default). 0 closes it at once.")

	flag.StringVar(&pageDenialMode, "page-denial-mode", string(host.PageDenialDiscover),
		"How the page gate renders a denial to a browser: \"discover\" sends the caller to the "+
			"first page they can reach carrying ?denied=<path>; \"forbid\" renders the 403 error "+
			"page. Non-HTML callers receive 403 in both modes.")

	srvDefaults := server.DefaultTimeouts()
	flag.DurationVar(&serverReadHeaderTimeout, "server-read-header-timeout", srvDefaults.ReadHeaderTimeout,
		"How long the inbound webserver waits for a request's headers. 0 disables the deadline.")
	flag.DurationVar(&serverReadTimeout, "server-read-timeout", srvDefaults.ReadTimeout,
		"How long the inbound webserver allows for reading a whole request. 0 disables the deadline.")
	flag.DurationVar(&serverWriteTimeout, "server-write-timeout", srvDefaults.WriteTimeout,
		"Connection-level write deadline for the inbound webserver. A chunked response that "+
			"keeps making progress has its per-request deadline pushed forward on every explicit "+
			"Flush; a handler that writes without flushing stays bounded. text/event-stream runs "+
			"on --server-stream-stall-timeout instead. See kdex-tech/host-manager#167. "+
			"0 disables the deadline entirely (and with it all per-request adjustment).")
	flag.DurationVar(&serverIdleTimeout, "server-idle-timeout", srvDefaults.IdleTimeout,
		"How long an idle keep-alive connection to the inbound webserver lingers. 0 disables the deadline.")
	flag.DurationVar(&serverStreamStallTimeout, "server-stream-stall-timeout", srvDefaults.StreamStallTimeout,
		"Sliding write deadline for a text/event-stream response, pushed forward on every "+
			"explicit Flush. Its own, much larger window than --server-write-timeout because an "+
			"SSE keep-alive cadence belongs to the backend — but a window still reclaims a stream "+
			"whose consumer stopped reading. 0 clears the deadline for SSE outright (unbounded "+
			"until TCP keepalive; see kdex-tech/host-manager#167).")

	flag.DurationVar(&refreshGraceWindow, "refresh-grace-window", 10*time.Second,
		"How long a rotated refresh token's result stays replayable, so concurrent refreshes "+
			"from one client do not race (RFC 9700 4.14). Exactly one rotation still occurs; "+
			"losers replay the winner's pair. 0 restores strict single-winner rotation. "+
			"Clamped to at most 1m: a longer window turns single-use rotation into replay.")

	flag.BoolVar(&functionNetworkPolicy, "function-network-policy", false,
		"If set, each Knative-served KDexFunction gets an ingress NetworkPolicy admitting only "+
			"--function-network-policy-namespaces on --function-network-policy-ports, so its pods "+
			"refuse direct calls from anywhere else. Unset deletes the ones an earlier run wrote. "+
			"Service-backed functions never get one. See kdex-tech/host-manager#333.")
	flag.StringVar(&functionNetworkPolicyNamespaces, "function-network-policy-namespaces",
		controller.DefaultFunctionNetworkPolicyNamespaces,
		"Comma-separated namespaces a function's NetworkPolicy admits: Knative serving's (the "+
			"activator and autoscaler) and the ingress controller's. Leaving the ingress one out "+
			"fails requests under load, when the activator steps out of the path.")
	flag.StringVar(&functionNetworkPolicyPorts, "function-network-policy-ports",
		controller.DefaultFunctionNetworkPolicyPorts,
		"Comma-separated TCP ports a function's NetworkPolicy admits: queue-proxy's 8012, 8013 "+
			"(h2c) and 8112 (internal TLS), and 9090/9091 (metrics). 8080, the user container's, "+
			"is refused: it bypasses queue-proxy.")

	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")

	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	if err := loadLogLevelsFromEnv(&namedLogLevels); err != nil {
		panic(err)
	}

	if zapEncoderEnv := os.Getenv("ZAP_ENCODER"); zapEncoderEnv != "" {
		enc := flag.CommandLine.Lookup("zap-encoder")
		if enc != nil {
			if err := enc.Value.Set(zapEncoderEnv); err != nil {
				panic(err)
			}
		}
	}

	if zapLogLevelEnv := os.Getenv("ZAP_LOG_LEVEL"); zapLogLevelEnv != "" {
		enc := flag.CommandLine.Lookup("zap-log-level")
		if enc != nil {
			if err := enc.Value.Set(zapLogLevelEnv); err != nil {
				panic(err)
			}
		}
	}

	if zapStacktraceLevelEnv := os.Getenv("ZAP_STACKTRACE_LEVEL"); zapStacktraceLevelEnv != "" {
		enc := flag.CommandLine.Lookup("zap-stacktrace-level")
		if enc != nil {
			if err := enc.Value.Set(zapStacktraceLevelEnv); err != nil {
				panic(err)
			}
		}
	}

	if zapTimeEncodingEnv := os.Getenv("ZAP_TIME_ENCODING"); zapTimeEncodingEnv != "" {
		if zapTimeEncodingEnv == "offset" {
			opts.TimeEncoder = func(t time.Time, pae zapcore.PrimitiveArrayEncoder) {
				pae.AppendString(t.Sub(start).String())
			}
		} else {
			enc := flag.CommandLine.Lookup("zap-time-encoding")
			if enc != nil {
				if err := enc.Value.Set(zapTimeEncodingEnv); err != nil {
					panic(err)
				}
			}
		}
	}

	logger, err := kdexlog.New(&opts, namedLogLevels)
	if err != nil {
		panic(err)
	}
	ctrl.SetLogger(logger)

	setupLog.Info("named log levels", "levels", namedLogLevels)

	// FAIL CLOSED on a typo. SetPageDenialMode coerces anything that is not
	// exactly "forbid" to "discover" -- the LESS strict of the two -- so
	// `--page-denial-mode=forbidden`, `Forbid` or a trailing space silently
	// bought the opposite of what the operator asked for, with no diagnostic
	// anywhere. A security knob must not resolve an unrecognised value to the
	// permissive setting; refusing to start is the only answer that cannot be
	// missed.
	if !host.PageDenialMode(pageDenialMode).IsValid() {
		setupLog.Error(nil, "invalid --page-denial-mode; refusing to start",
			"value", pageDenialMode, "valid", host.PageDenialModes)
		os.Exit(1)
	}

	// The per-function NetworkPolicy setting (#333). A bad namespace or port
	// refuses to start, even when the setting is off, so it cannot surface
	// first as a black-holed function the day someone turns it on.
	functionNetworkPolicyConfig, err := controller.ParseFunctionNetworkPolicy(
		functionNetworkPolicy, functionNetworkPolicyNamespaces, functionNetworkPolicyPorts)
	if err != nil {
		setupLog.Error(err, "invalid function network policy flags; refusing to start")
		os.Exit(1)
	}

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("disabling http/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName,
			"webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// The Metrics options configure the server (--metrics-bind-address enables it).
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.21.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// To use certificates managed by cert-manager, mount them and pass
	// --metrics-cert-path.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName,
			"metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	controllerNamespace := controller.ControllerNamespace()

	// The cache is scoped to the host's namespace and its
	// spec.referenceNamespaces (#290); see hostCacheOptions.
	restConfig := ctrl.GetConfigOrDie()
	cacheOptions, err := managerCacheOptions(restConfig, controllerNamespace, referenceNamespacesFlag)
	if err != nil {
		setupLog.Error(err, "unable to scope the cache")
		os.Exit(1)
	}

	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Cache: cacheOptions,
		Controller: config.Controller{
			Logger: logger,
		},
		// Bounded so the whole SIGTERM sequence -- drain, web stop
		// (server.StopTimeout), then this -- fits the pod's grace period.
		// controller-runtime's own default is 30s, which alone fills the
		// Kubernetes default grace period.
		GracefulShutdownTimeout: ptr.To(managerStopTimeout),
		HealthProbeBindAddress:  probeAddr,
		LeaderElection:          false,
		Logger:                  logger,
		Metrics:                 metricsServerOptions,
		Scheme:                  scheme,
		WebhookServer:           webhookServer,
	})
	if err != nil {
		setupLog.Error(err, "unable to start manager")
		os.Exit(1)
	}

	conf := configuration.LoadConfiguration(configFile, scheme)

	var cacheManager cache.CacheManager
	if cacheAddr != "" {
		var err error
		cacheManager, err = cache.NewCacheManager(cacheAddr, focalHost, nil)
		if err != nil {
			setupLog.Error(err, "unable to create cache")
			os.Exit(1)
		}
		setupLog.Info("Using cache service", "cache-address", cacheAddr)
	} else {
		cacheManager, _ = cache.NewCacheManager("", "", nil)
	}

	hostHandler := host.NewHostHandler(mgr.GetClient(), focalHost, controllerNamespace, logger.WithName("host"), cacheManager).
		SetProxyTimeouts(host.ProxyTimeouts{
			DialTimeout:           proxyDialTimeout,
			ResponseHeaderTimeout: proxyResponseHeaderTimeout,
			IdleConnTimeout:       proxyIdleConnTimeout,
		}).
		SetPageDenialMode(host.PageDenialMode(pageDenialMode))
	requeueDelay := time.Duration(requeueDelaySeconds) * time.Second

	if err := (&controller.KDexInternalHostReconciler{
		Client:                    mgr.GetClient(),
		ControllerNamespace:       controllerNamespace,
		Configuration:             conf,
		DeployerServiceAccount:    os.Getenv("FUNCTION_DEPLOYER_SERVICE_ACCOUNT"),
		FocalHost:                 focalHost,
		HostHandler:               hostHandler,
		HostManagerServiceAccount: os.Getenv("KUBERNETES_SERVICE_ACCOUNT"),
		Port:                      webserverPort(webserverAddr),
		RefreshGraceWindow:        refreshGraceWindow,
		RequeueDelay:              requeueDelay,
		Scheme:                    mgr.GetScheme(),
		ServiceName:               serviceName,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexInternalHost")
		os.Exit(1)
	}
	if err := (&controller.KDexInternalPackageReferencesReconciler{
		Client:              mgr.GetClient(),
		Configuration:       conf,
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		RequeueDelay:        requeueDelay,
		Scheme:              mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexInternalPackageReferences")
		os.Exit(1)
	}
	if err := (&controller.KDexInternalTranslationReconciler{
		Client:              mgr.GetClient(),
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		HostHandler:         hostHandler,
		RequeueDelay:        requeueDelay,
		Scheme:              mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexInternalTranslation")
		os.Exit(1)
	}
	if err := (&controller.KDexInternalUtilityPageReconciler{
		Client:              mgr.GetClient(),
		Configuration:       conf,
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		HostHandler:         hostHandler,
		RequeueDelay:        requeueDelay,
		Scheme:              mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexInternalUtilityPage")
		os.Exit(1)
	}
	if err := (&controller.KDexPageReconciler{
		Client:              mgr.GetClient(),
		Configuration:       conf,
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		HostHandler:         hostHandler,
		RequeueDelay:        requeueDelay,
		Scheme:              mgr.GetScheme(),
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexPage")
		os.Exit(1)
	}
	// FUNCTION_IMAGE_PREFIX overrides the function-image path segment before
	// <func> (default: HostRef.Name+"/"). LookupEnv distinguishes unset
	// (nil -> host-name default) from set-empty ("" -> flat path).
	var functionImagePrefix *string
	if v, ok := os.LookupEnv("FUNCTION_IMAGE_PREFIX"); ok {
		functionImagePrefix = &v
	}
	if err := (&controller.KDexFunctionReconciler{
		Client:              mgr.GetClient(),
		Configuration:       conf,
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		FunctionImagePrefix: functionImagePrefix,
		HostHandler:         hostHandler,
		RequeueDelay:        requeueDelay,
		Scheme:              mgr.GetScheme(),
		Recorder:            mgr.GetEventRecorder("kdexfunction"),

		FunctionNetworkPolicy: functionNetworkPolicyConfig,
	}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to create controller", "controller", "KDexFunction")
		os.Exit(1)
	}
	// +kubebuilder:scaffold:builder

	if err := addProbes(mgr, hostHandler.ReadinessCheck(start, readinessTimeout, nil)); err != nil {
		setupLog.Error(err, "unable to set up probes")
		os.Exit(1)
	}

	if pprofAddr != "" && strings.Contains(pprofAddr, ":") {
		setupLog.Info("starting pprof server", "address", pprofAddr)
		go func() {
			runtime.SetBlockProfileRate(1)
			log.Println(http.ListenAndServe(pprofAddr, nil))
		}()
	}

	ctx := ctrl.SetupSignalHandler()

	srv, appliedTimeouts := server.New(webserverAddr, hostHandler, server.Timeouts{
		ReadHeaderTimeout:  serverReadHeaderTimeout,
		ReadTimeout:        serverReadTimeout,
		WriteTimeout:       serverWriteTimeout,
		IdleTimeout:        serverIdleTimeout,
		StreamStallTimeout: serverStreamStallTimeout,
	})

	// Report an applied stall window that differs from what the operator
	// wrote. Clamped rather than rejected for the same reason
	// --refresh-grace-window is (see internal/auth/exchange.go): this
	// process is the site's serving path. Logged loudly because a running
	// config that silently disagrees with the flags is exactly what makes
	// the inversion hard to find. See kdex-tech/host-manager#173.
	if appliedTimeouts.StreamStallTimeout != serverStreamStallTimeout {
		setupLog.Info(
			"--server-stream-stall-timeout was below --server-write-timeout and has been clamped up to it; "+
				"the stall window is the SSE-specific sliding deadline and is meant to be the LARGER of the two, "+
				"so a lower value made text/event-stream responses more fragile than ordinary chunked responses",
			"requested", serverStreamStallTimeout.String(),
			"applied", appliedTimeouts.StreamStallTimeout.String(),
			"server-write-timeout", serverWriteTimeout.String())
	}

	ln, err := net.Listen("tcp", webserverAddr)
	if err != nil {
		setupLog.Error(err, "unable to listen", "address", webserverAddr)
		os.Exit(1)
	}
	// SIGTERM drains the web server first (server.Serve), and only then stops
	// the manager: pages, proxying and auth read the manager's cache, so it
	// must outlive every request the drain still serves.
	served := server.Serve(ctx, srv, ln, shutdownDrain, server.StopTimeout, setupLog)
	mgrCtx, stopMgr := context.WithCancel(context.Background())
	var serveErr error
	go func() {
		serveErr = <-served
		stopMgr()
	}()

	setupLog.Info("starting manager")
	if err := mgr.Start(mgrCtx); err != nil {
		setupLog.Error(err, "problem running manager")
		os.Exit(1)
	}
	// The manager has stopped: no reconcile asks for a rebuild any more,
	// and a debounced one still pending must not run after it (#325 quad).
	hostHandler.StopRebuilds()
	// mgr.Start returned because stopMgr ran, after serveErr was set. A web
	// server that died on its own takes the pod down with it, but must not
	// look like a clean stop.
	if serveErr != nil {
		os.Exit(1)
	}
}

func loadLogLevelsFromEnv(namedLogLevelPairs *kdexlog.NamedLogLevelPairs) error {
	blob := os.Getenv("NAMED_LOG_LEVELS")

	for part := range strings.FieldsSeq(blob) {
		if err := namedLogLevelPairs.Set(part); err != nil {
			return err
		}
	}

	return nil
}

func webserverPort(address string) int32 {
	idx := strings.LastIndexAny(address, ":")

	if idx == -1 {
		return 80
	}

	i, err := strconv.ParseInt(address[idx+1:], 10, 32)

	if err != nil {
		panic(err)
	}

	return int32(i)
}

// managerCacheOptions validates the controller namespace, records the focal
// host's referenceNamespaces, and returns the scoped cache options.
func managerCacheOptions(restConfig *rest.Config, controllerNamespace, referenceNamespacesFlag string) (crcache.Options, error) {
	if controllerNamespace == "" {
		// An empty namespace in the cache options means every namespace:
		// the scoping would silently become cluster-wide.
		return crcache.Options{}, errors.New(
			"cannot determine the controller namespace (no service-account namespace file, POD_NAMESPACE unset)")
	}
	referenceNamespaces := controller.ParseReferenceNamespaces(referenceNamespacesFlag)
	controller.SetReferenceNamespaces(referenceNamespaces)
	setupLog.Info("scoping the cache", "hostNamespace", controllerNamespace, "referenceNamespaces", referenceNamespaces)

	httpClient, err := rest.HTTPClientFor(restConfig)
	if err != nil {
		return crcache.Options{}, err
	}
	mapper, err := apiutil.NewDynamicRESTMapper(restConfig, httpClient)
	if err != nil {
		return crcache.Options{}, err
	}
	return hostCacheOptions(controllerNamespace, controller.CacheNamespaces(controllerNamespace, referenceNamespaces), mapper)
}

// hostCacheOptions scopes the manager's cache (#290). Every namespaced kind
// is cached in the host's namespace and its referenceNamespaces by default:
// the kdex.dev kinds a reference can name, and the Services and
// EndpointSlices a function backend can point at. The kinds that only ever
// live in, or are only ever read from, the host's own namespace are cached
// there alone, so a reference namespace costs informers only for what a
// reference can reach. Secrets are host-namespace-only whatever the list
// says (#242). Cluster-scoped kinds are unaffected. The optional CRDs
// (Gateway API's HTTPRoute, kpack's Image) are scoped only when installed:
// a ByObject entry for a kind the cluster does not serve fails the manager
// at startup.
func hostCacheOptions(hostNamespace string, referenceable []string, mapper meta.RESTMapper) (crcache.Options, error) {
	defaults := make(map[string]crcache.Config, len(referenceable))
	for _, ns := range referenceable {
		defaults[ns] = crcache.Config{}
	}
	hostOnlyKinds := []client.Object{
		&corev1.Secret{}, &corev1.ConfigMap{}, &corev1.Pod{}, &corev1.ServiceAccount{},
		&corev1.PersistentVolumeClaim{}, &batchv1.Job{}, &batchv1.CronJob{}, &appsv1.Deployment{},
		&networkingv1.Ingress{}, &networkingv1.NetworkPolicy{},
		// kdex.dev kinds no reference can name in another namespace: the
		// internal kinds, pages and functions (hostRef and rewrite targets
		// are same-namespace), and roles.
		&kdexv1alpha1.KDexInternalHost{}, &kdexv1alpha1.KDexInternalPackageReferences{},
		&kdexv1alpha1.KDexInternalTranslation{}, &kdexv1alpha1.KDexInternalUtilityPage{},
		&kdexv1alpha1.KDexPage{}, &kdexv1alpha1.KDexFunction{},
		&kdexv1alpha1.KDexRole{}, &kdexv1alpha1.KDexRoleBinding{},
	}
	httpRouteGVK := schema.GroupVersionKind{Group: gatewayv1.GroupName, Version: "v1", Kind: "HTTPRoute"}
	if ok, err := controller.CRDExistsIn(mapper, httpRouteGVK); err != nil {
		return crcache.Options{}, err
	} else if ok {
		hostOnlyKinds = append(hostOnlyKinds, &gatewayv1.HTTPRoute{})
	}
	if ok, err := controller.CRDExistsIn(mapper, internal.KPackImageGVK); err != nil {
		return crcache.Options{}, err
	} else if ok {
		image := &unstructured.Unstructured{}
		image.SetGroupVersionKind(internal.KPackImageGVK)
		hostOnlyKinds = append(hostOnlyKinds, image)
	}

	hostOnly := crcache.ByObject{Namespaces: map[string]crcache.Config{hostNamespace: {}}}
	byObject := make(map[client.Object]crcache.ByObject, len(hostOnlyKinds))
	for _, obj := range hostOnlyKinds {
		byObject[obj] = hostOnly
	}
	return crcache.Options{DefaultNamespaces: defaults, ByObject: byObject}, nil
}

// managerStopTimeout bounds the manager's graceful stop, the last step of the
// SIGTERM sequence (after the web drain and server.StopTimeout).
const managerStopTimeout = 10 * time.Second

// addProbes registers the liveness and readiness checks.
//
// Liveness is a ping. Readiness is the host's bounded load gate
// (HostHandler.ReadinessCheck): not ready until the host has loaded and no mux
// rebuild is pending or failed (#325), or until --readiness-timeout has
// passed regardless. An ungated probe moved traffic to a pod that 404ed every
// route until its first reconcile; an unbounded gate on a host that cannot
// load (one broken page, a reference the new referenceNamespaces refuses)
// would leave the old and new pods reconciling side by side indefinitely,
// with LeaderElection off (#290).
func addProbes(mgr ctrl.Manager, ready healthz.Checker) error {
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	return mgr.AddReadyzCheck("readyz", ready)
}
