// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build trivy && (docker || containerd || crio)

// Package trivy implement a simple overlayfs like filesystem to be able to
// scan through layered filesystems.
package trivy

import (
	"context"
	"errors"
	"fmt"

	workloadmeta "github.com/DataDog/datadog-agent/comp/core/workloadmeta/def"
	pkgconfigsetup "github.com/DataDog/datadog-agent/pkg/config/setup"
	"github.com/DataDog/datadog-agent/pkg/sbom"
	"github.com/DataDog/datadog-agent/pkg/util/log"
	"github.com/DataDog/ddtrivy"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// errLayerCountMismatch fires when an overlayfs mount (or equivalent
// source for docker / crio) exposes a different number of layer paths
// than the image config has diff_ids. The two are 1:1 by OCI spec
// (manifest.md L70-72, config.md L220) and by the storage backends'
// contracts; a divergence is a signal that some upstream invariant has
// been violated and we should refuse to scan rather than guess.
var errLayerCountMismatch = errors.New("overlayfs mount layer count does not match image config")

// fakeContainer adapts a pre-paired set of LayerPaths into the
// ftypes.Container surface trivy expects. It carries imgMeta separately
// so the CRI-O wrapper can read its History entries for ConfigFile().
type fakeContainer struct {
	imgMeta *workloadmeta.ContainerImageMetadata
	layers  []ftypes.LayerPath
}

// newFakeContainer wraps an already-paired LayerPath slice. Callers
// (buildContainerdLayerPaths, buildDockerLayerPaths,
// buildCRIOLayerPaths) are responsible for constructing each
// {DiffID, Digest, Path} triple atomically; this constructor performs
// no further validation, so a desync at this point would have been
// introduced by the caller.
func newFakeContainer(layers []ftypes.LayerPath, imgMeta *workloadmeta.ContainerImageMetadata) *fakeContainer {
	return &fakeContainer{imgMeta: imgMeta, layers: layers}
}

// diffIDs returns the DiffIDs of c's layers in image-config (bottom-up) order.
func (c *fakeContainer) diffIDs() []string {
	out := make([]string, len(c.layers))
	for i, l := range c.layers {
		out[i] = l.DiffID
	}
	return out
}

func (c *fakeContainer) LayerByDiffID(hash string) (ftypes.LayerPath, error) {
	for _, layer := range c.layers {
		if layer.DiffID == hash {
			return layer, nil
		}
	}
	return ftypes.LayerPath{}, errors.New("not found")
}

func (c *fakeContainer) LayerByDigest(hash string) (ftypes.LayerPath, error) {
	for _, layer := range c.layers {
		if layer.Digest == hash {
			return layer, nil
		}
	}
	return ftypes.LayerPath{}, errors.New("not found")
}

func (c *fakeContainer) Layers() []ftypes.LayerPath {
	return c.layers
}

func (c *Collector) scanOverlayFS(ctx context.Context, layers []string, ctr ftypes.Container, imgMeta *workloadmeta.ContainerImageMetadata, scanOptions sbom.ScanOptions) (*Report, error) {
	var cache CacheWithCleaner
	if pkgconfigsetup.Datadog().GetBool("sbom.container_image.overlayfs_disable_cache") {
		cache = newMemoryCache()
	} else {
		globalCache, err := c.GetCache()
		if err != nil {
			return nil, err
		}
		cache = globalCache
	}

	if cache == nil {
		return nil, errors.New("failed to get cache for scan")
	}

	log.Debugf("Generating SBOM for image %s using overlayfs %+v", imgMeta.ID, layers)

	artifactOptions := getDefaultArtifactOption(scanOptions)
	trivyReport, err := ddtrivy.ScanOverlays(ctx, artifactOptions, cache, ctr)
	if err != nil {
		return nil, fmt.Errorf("unable to scan overlayfs image, err: %w", err)
	}

	return c.buildReport(trivyReport, imgMeta.ID)
}
