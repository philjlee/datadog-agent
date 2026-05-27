// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build trivy && crio

package trivy

import (
	"errors"
	"testing"

	workloadmeta "github.com/DataDog/datadog-agent/comp/core/workloadmeta/def"
)

func TestBuildCRIOLayerPaths(t *testing.T) {
	// Distinct namespaces for DiffID (encoded in path) and Digest (in
	// imgMeta) so a positional swap is detectable -- the same-name
	// fixtures of the original test let an off-by-one go silently.
	imgMeta := &workloadmeta.ContainerImageMetadata{
		Layers: []workloadmeta.ContainerImageLayer{
			{Digest: "sha256:digest_base"},
			{Digest: ""}, // empty-history marker; must be skipped
			{Digest: "sha256:digest_middle"},
			{Digest: "sha256:digest_top"},
		},
	}
	// GetCRIOImageLayers prepends each path while iterating
	// imgMeta.Layers, so its output is top-to-base.
	lowerDirs := []string{
		"/var/lib/containers/storage/overlay/diff_top/diff",
		"/var/lib/containers/storage/overlay/diff_middle/diff",
		"/var/lib/containers/storage/overlay/diff_base/diff",
	}

	t.Run("happy_path_pairs_in_image_config_order", func(t *testing.T) {
		got, err := buildCRIOLayerPaths(imgMeta, lowerDirs)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := []struct{ diffID, digest, path string }{
			{"sha256:diff_base", "sha256:digest_base", "/var/lib/containers/storage/overlay/diff_base/diff"},
			{"sha256:diff_middle", "sha256:digest_middle", "/var/lib/containers/storage/overlay/diff_middle/diff"},
			{"sha256:diff_top", "sha256:digest_top", "/var/lib/containers/storage/overlay/diff_top/diff"},
		}
		if len(got) != len(want) {
			t.Fatalf("len = %d, want %d", len(got), len(want))
		}
		for i, w := range want {
			if got[i].DiffID != w.diffID || got[i].Digest != w.digest || got[i].Path != w.path {
				t.Errorf("[%d] = {%q, %q, %q}, want {%q, %q, %q}",
					i, got[i].DiffID, got[i].Digest, got[i].Path,
					w.diffID, w.digest, w.path)
			}
		}
	})

	t.Run("count_mismatch_extra_lower_dir", func(t *testing.T) {
		extra := append([]string{}, lowerDirs...)
		extra = append(extra, "/var/lib/containers/storage/overlay/diff_spurious/diff")
		_, err := buildCRIOLayerPaths(imgMeta, extra)
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})

	t.Run("count_mismatch_short_lower_dir", func(t *testing.T) {
		_, err := buildCRIOLayerPaths(imgMeta, lowerDirs[:1])
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})
}
