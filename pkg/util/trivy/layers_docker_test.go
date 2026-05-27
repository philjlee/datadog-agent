// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build trivy && docker

package trivy

import (
	"errors"
	"testing"

	dimage "github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/storage"
)

// dockerInspect builds a synthetic docker InspectResponse modelling an
// overlay2-backed image. lower is a colon-joined chain of paths
// (top-down except the topmost, per docker daemon convention), upper
// is the topmost path. diffIDs is in image-config (bottom-up) order.
func dockerInspect(lower, upper string, diffIDs []string) dimage.InspectResponse {
	return dimage.InspectResponse{
		GraphDriver: &storage.DriverData{
			Name: "overlay2",
			Data: map[string]string{
				"LowerDir": lower,
				"UpperDir": upper,
			},
		},
		RootFS: dimage.RootFS{Layers: diffIDs},
	}
}

func TestBuildDockerLayerPaths(t *testing.T) {
	diffIDs := []string{
		"sha256:base",
		"sha256:mid1",
		"sha256:mid2",
		"sha256:top",
	}

	t.Run("happy_path_pairs_diffid_with_path", func(t *testing.T) {
		// LowerDir is top-down without the topmost: mid2 -> mid1 -> base.
		// UpperDir is the topmost (top).
		// After reversal in buildDockerLayerPaths the slice is:
		//   [base, mid1, mid2, top]
		inspect := dockerInspect("/dock/mid2:/dock/mid1:/dock/base", "/dock/top", diffIDs)
		got, err := buildDockerLayerPaths(inspect)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		wantPaths := []string{"/dock/base", "/dock/mid1", "/dock/mid2", "/dock/top"}
		if len(got) != len(diffIDs) {
			t.Fatalf("len = %d, want %d", len(got), len(diffIDs))
		}
		for i := range got {
			if got[i].DiffID != diffIDs[i] {
				t.Errorf("[%d] DiffID = %q, want %q", i, got[i].DiffID, diffIDs[i])
			}
			if got[i].Path != wantPaths[i] {
				t.Errorf("[%d] Path = %q, want %q", i, got[i].Path, wantPaths[i])
			}
			// Docker daemon does not expose per-layer manifest digests
			// reliably; the builder leaves Digest empty rather than
			// risk pairing a wrong one.
			if got[i].Digest != "" {
				t.Errorf("[%d] Digest = %q, want empty", i, got[i].Digest)
			}
		}
	})

	t.Run("count_mismatch_too_few_paths", func(t *testing.T) {
		inspect := dockerInspect("/dock/mid1:/dock/base", "/dock/top", diffIDs) // 3 paths, 4 diff_ids
		_, err := buildDockerLayerPaths(inspect)
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})

	t.Run("count_mismatch_too_many_paths", func(t *testing.T) {
		inspect := dockerInspect("/dock/spurious:/dock/mid2:/dock/mid1:/dock/base", "/dock/top", diffIDs) // 5 paths
		_, err := buildDockerLayerPaths(inspect)
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})

	t.Run("only_upperdir_single_layer", func(t *testing.T) {
		inspect := dockerInspect("", "/dock/only", []string{"sha256:only"})
		got, err := buildDockerLayerPaths(inspect)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != 1 || got[0].Path != "/dock/only" || got[0].DiffID != "sha256:only" {
			t.Errorf("got %+v, want single entry mapping the only diff_id to UpperDir", got)
		}
	})
}
