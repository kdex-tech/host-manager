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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// lineSink is a logr sink that records every line it is given.
type lineSink struct {
	mu    sync.Mutex
	lines []string
}

func (s *lineSink) logger() logr.Logger {
	return funcr.New(func(prefix, args string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.lines = append(s.lines, prefix+" "+args)
	}, funcr.Options{Verbosity: 10})
}

func (s *lineSink) count(substr string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lines {
		if strings.Contains(l, substr) {
			n++
		}
	}
	return n
}

func snifferDeprecationHost(devMode bool) *kdexv1alpha1.KDexInternalHost {
	return &kdexv1alpha1.KDexInternalHost{
		ObjectMeta: metav1.ObjectMeta{Name: "sniff", Namespace: "sniff-ns"},
		Spec: kdexv1alpha1.KDexInternalHostSpec{KDexHostSpec: kdexv1alpha1.KDexHostSpec{
			DevMode: devMode,
		}},
	}
}

// A devMode host enables the Request Sniffer, which is deprecated (#335):
// the reconciler says so once per process, not on every reconcile, and the
// line names the sniffer, not devMode, which also gates the dev keys and dev
// OIDC.
func TestRequestSniffer_DeprecationLoggedOncePerProcess(t *testing.T) {
	sink := &lineSink{}
	log := sink.logger()
	r := &KDexInternalHostReconciler{}
	functions := &kdexv1alpha1.KDexFunctionList{}
	kih := snifferDeprecationHost(true)

	for range 2 {
		snif := r.requestSniffer(context.Background(), log, kih, functions, time.Now())
		require.NotNil(t, snif, "devMode still enables the sniffer")
	}

	assert.Equal(t, 1, sink.count("DEPRECATED: devMode enables the Request Sniffer"), "one line across two reconciles")
	assert.Equal(t, 1, sink.count("kdex-tech/host-manager#335"))
	assert.Equal(t, 1, sink.count("devMode's dev keys and dev OIDC are unaffected"))
}

func TestRequestSniffer_NoDeprecationWithoutDevMode(t *testing.T) {
	sink := &lineSink{}
	log := sink.logger()
	r := &KDexInternalHostReconciler{}
	functions := &kdexv1alpha1.KDexFunctionList{}
	kih := snifferDeprecationHost(false)

	for range 2 {
		assert.Nil(t, r.requestSniffer(context.Background(), log, kih, functions, time.Now()))
	}

	assert.Zero(t, sink.count("DEPRECATED"))
}
