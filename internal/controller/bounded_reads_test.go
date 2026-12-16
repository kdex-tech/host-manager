/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/kdex-tech/host-manager/internal/utils"
)

// The importmap is read into memory, from a raw JSON layer or a tar entry,
// so both are bounded, and one past the bound is refused, not stored.
func TestFindImportmapInLayers_BoundsTheImportmap(t *testing.T) {
	importmap := func(n int) string {
		head := `{"imports":{"a":"/a.js"},"pad":"`
		return head + strings.Repeat("a", n-len(head)-2) + `"}`
	}

	for _, tt := range []struct {
		name    string
		size    int
		wantErr bool
	}{
		{name: "at the bound", size: maxImportmapBytes},
		{name: "past the bound", size: maxImportmapBytes + 1, wantErr: true},
	} {
		t.Run("raw JSON layer "+tt.name, func(t *testing.T) {
			body := importmap(tt.size)
			dgst := digest.FromString(body)
			store := blobs{dgst: []byte(body)}
			got, err := FindImportmapInLayers(context.Background(),
				[]ImportmapLayer{layer("application/json", dgst, len(body))}, store.fetcher())
			if tt.wantErr {
				require.Error(t, err)
				assert.True(t, errors.Is(err, utils.ErrTooLarge), "error %v", err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, tt.size)
		})
		t.Run("tar entry "+tt.name, func(t *testing.T) {
			data, dgst := makeTarGz(t, map[string]string{"importmap.json": importmap(tt.size)})
			store := blobs{dgst: data}
			got, err := FindImportmapInLayers(context.Background(),
				[]ImportmapLayer{layer(tarGzMediaType, dgst, len(data))}, store.fetcher())
			if tt.wantErr {
				require.Error(t, err)
				assert.True(t, errors.Is(err, utils.ErrTooLarge), "error %v", err)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got, tt.size)
		})
	}
}

// A node_modules package.json is read into memory, so it is bounded; one past
// the bound fails the verification rather than being read whole.
func TestVerifyPinnedVersions_BoundsAPackageJSON(t *testing.T) {
	big := `{"name":"react","version":"19.0.0","description":"` + strings.Repeat("a", maxPackageJSONBytes) + `"}`
	data, dgst := makeTarGz(t, map[string]string{"node_modules/react/package.json": big})
	store := blobs{dgst: data}

	_, err := VerifyPinnedVersions(context.Background(),
		[]ImportmapLayer{layer(tarGzMediaType, dgst, len(data))},
		map[string]string{"react": "19.0.0"}, store.fetcher())
	require.Error(t, err)
	assert.True(t, errors.Is(err, utils.ErrTooLarge), "error %v", err)
}

// A manifest is read up to the size its descriptor declares, which is itself
// bounded: a registry streaming more than it declared, or declaring more than
// any real manifest needs, is refused.
func TestReadManifestLayers_BoundsTheManifest(t *testing.T) {
	manifest := []byte(`{"layers":[{"mediaType":"application/json","digest":"sha256:` +
		strings.Repeat("a", 64) + `","size":2}]}`)
	desc := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Size: int64(len(manifest))}

	layers, err := readManifestLayers(bytes.NewReader(manifest), desc)
	require.NoError(t, err)
	require.Len(t, layers, 1)
	assert.Equal(t, int64(2), layers[0].Size)

	// Whitespace after the value is valid JSON, so only the bound refuses it.
	streamed := append(append([]byte{}, manifest...), bytes.Repeat([]byte(" "), 1<<20)...)
	_, err = readManifestLayers(bytes.NewReader(streamed), desc)
	require.Error(t, err, "a manifest streamed past its declared size was read")
	assert.True(t, errors.Is(err, utils.ErrTooLarge), "error %v", err)

	huge := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Size: maxManifestBytes + 1}
	_, err = readManifestLayers(bytes.NewReader(streamed), huge)
	require.Error(t, err, "a manifest declaring more than %d bytes was read", maxManifestBytes)
	assert.True(t, errors.Is(err, utils.ErrTooLarge), "error %v", err)
}
