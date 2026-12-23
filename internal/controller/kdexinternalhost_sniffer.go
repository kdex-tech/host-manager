/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"context"
	"time"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/sniffer"
)

// snifferDeprecationMessage names the Request Sniffer, not devMode: devMode
// also selects the dev keys and dev OIDC, which stay.
const snifferDeprecationMessage = "DEPRECATED: devMode enables the Request Sniffer, which is deprecated and " +
	"will be removed in the next minor release (kdex-tech/host-manager#335). " +
	"devMode's dev keys and dev OIDC are unaffected."

// requestSniffer returns the Request Sniffer a devMode host enables, or nil.
// The sniffer is deprecated (#335), and the first devMode host this process
// reconciles logs that once; later reconciles stay quiet.
func (r *KDexInternalHostReconciler) requestSniffer(
	ctx context.Context,
	log logr.Logger,
	internalHost *kdexv1alpha1.KDexInternalHost,
	functions *kdexv1alpha1.KDexFunctionList,
	reconcileTime time.Time,
) *sniffer.RequestSniffer {
	if !internalHost.Spec.DevMode {
		return nil
	}

	r.snifferDeprecation.Do(func() {
		log.Info(snifferDeprecationMessage)
	})

	return &sniffer.RequestSniffer{
		BasePathRegex: (&kdexv1alpha1.API{}).BasePathRegex(),
		CreateFunc: func(obj client.Object, f controllerutil.MutateFn) (controllerutil.OperationResult, error) {
			return controllerutil.CreateOrUpdate(ctx, r.Client, obj, f)
		},
		Functions: func() []kdexv1alpha1.KDexFunction {
			return functions.Items
		},
		HostName:      internalHost.Name,
		ItemPathRegex: (&kdexv1alpha1.API{}).ItemPathRegex(),
		OpenAPIBuilder: func() *ko.Builder {
			return r.HostHandler.GetOpenAPIBuilder()
		},
		Namespace:     internalHost.Namespace,
		ReconcileTime: reconcileTime,
		SecuritySchemes: func() *openapi.SecuritySchemes {
			return r.HostHandler.SecuritySchemes()
		},
	}
}
