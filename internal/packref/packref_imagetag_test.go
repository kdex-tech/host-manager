/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package packref

import (
	"context"
	"fmt"
	"testing"

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"kdex.dev/crds/configuration"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// TestPackRefJob_ImageTagIsTheIPRGeneration pins that the pushed packages tag
// is the IPR's generation, not the host's. The harvest records
// "<registry>/<name>/packages:<ipr.Generation>@<digest>", the Job is named
// "<name>-packages-<ipr.Generation>", and ImageBuiltForCurrentGeneration
// compares against ipr.Generation; a tag from the host generation pushed to a
// tag that status never names, and could reuse an earlier build's tag.
func TestPackRefJob_ImageTagIsTheIPRGeneration(t *testing.T) {
	scheme := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(scheme))
	require.NoError(t, batchv1.AddToScheme(scheme))
	require.NoError(t, kdexv1alpha1.AddToScheme(scheme))

	ipr := &kdexv1alpha1.KDexInternalPackageReferences{
		ObjectMeta: metav1.ObjectMeta{Name: "ipr", Namespace: "dev", Generation: 3, UID: "u-ipr"},
	}
	host := &kdexv1alpha1.KDexInternalHost{
		ObjectMeta: metav1.ObjectMeta{Name: "h", Namespace: "dev", Generation: 7},
	}

	p := &PackRef{
		Client:        fake.NewClientBuilder().WithScheme(scheme).Build(),
		ConfigMap:     &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "cm", Namespace: "dev"}},
		InternalHost:  host,
		ImageRegistry: "example.com",
		NPMSecret:     corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "npmrc", Namespace: "dev"}},
		Log:           logr.Discard(),
		Packages:      &configuration.Packages{PackagerImage: "pkg", ToolsImage: "tools"},
		Scheme:        scheme,
	}

	job, err := p.GetOrCreatePackRefJob(context.Background(), ipr)
	require.NoError(t, err)
	require.NotNil(t, job)
	assert.Equal(t, "ipr-packages-3", job.Name)

	var imageURLs []string
	spec := job.Spec.Template.Spec
	for _, c := range append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...) {
		for _, e := range c.Env {
			if e.Name == "IMAGE_URL" {
				imageURLs = append(imageURLs, e.Value)
			}
		}
	}
	require.NotEmpty(t, imageURLs, "the packager must be told where to push")
	for _, u := range imageURLs {
		assert.Equal(t, fmt.Sprintf("example.com/ipr/packages:%d", ipr.Generation), u,
			"the pushed tag must be the IPR generation the harvest records, not the host generation")
	}
}
