// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build trivy && containerd

package trivy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/containerd/containerd/mount"
	"github.com/containerd/containerd/snapshots"
	"github.com/containerd/errdefs"
	"github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/identity"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// canonicalEmptyDiffID is sha256 of an empty tar. trivy used to
// special-case this value because the old positional pairing kept
// reusing it across images sharing the same canonical empty layer.
const canonicalEmptyDiffID = "sha256:5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef"

// d wraps digest.FromString for terser test fixtures.
func d(s string) digest.Digest { return digest.FromString(s) }

func TestComputeChainIDs_MatchesUpstream(t *testing.T) {
	cases := []struct {
		name    string
		diffIDs []digest.Digest
	}{
		{"empty", nil},
		{"single", []digest.Digest{d("layer0")}},
		{"two", []digest.Digest{d("layer0"), d("layer1")}},
		{"twelve", []digest.Digest{
			d("0"), d("1"), d("2"), d("3"), d("4"), d("5"),
			d("6"), d("7"), d("8"), d("9"), d("10"), d("11"),
		}},
		{"with-canonical-empty-in-middle", []digest.Digest{
			d("base"), d("middle"), digest.Digest(canonicalEmptyDiffID), d("top"),
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := computeChainIDs(tc.diffIDs)

			// Reference: identity.ChainIDs mutates in place, so copy.
			ref := make([]digest.Digest, len(tc.diffIDs))
			copy(ref, tc.diffIDs)
			identity.ChainIDs(ref)
			want := ref

			if len(got) != len(want) {
				t.Fatalf("len(got)=%d, len(want)=%d", len(got), len(want))
			}
			for i := range got {
				if got[i] != want[i] {
					t.Errorf("chainIDs[%d] = %q, want %q", i, got[i], want[i])
				}
			}

			if len(tc.diffIDs) >= 2 && tc.diffIDs[1] != d("1") && tc.name == "twelve" {
				t.Errorf("computeChainIDs mutated its input: diffIDs[1] = %q", tc.diffIDs[1])
			}
		})
	}
}

// fakeSnapshotter is a minimal snapshotterStat. An unset entry returns
// ErrNotFound, mirroring containerd's behaviour for unknown chainIDs.
type fakeSnapshotter struct {
	infos map[string]snapshots.Info
}

func (f *fakeSnapshotter) Stat(_ context.Context, key string) (snapshots.Info, error) {
	if info, ok := f.infos[key]; ok {
		return info, nil
	}
	return snapshots.Info{}, errdefs.ErrNotFound
}

// snapshotterFromChain populates a fakeSnapshotter so Stat(chain[i])
// returns Parent=chain[i-1] (and empty Parent for the base).
func snapshotterFromChain(chain []digest.Digest) *fakeSnapshotter {
	infos := make(map[string]snapshots.Info, len(chain))
	for i, c := range chain {
		info := snapshots.Info{Name: c.String()}
		if i > 0 {
			info.Parent = chain[i-1].String()
		}
		infos[c.String()] = info
	}
	return &fakeSnapshotter{infos: infos}
}

func TestVerifyChainAgainstSnapshotter(t *testing.T) {
	chain := []digest.Digest{d("c0"), d("c0c1"), d("c0c1c2")}

	t.Run("happy_path", func(t *testing.T) {
		if err := verifyChainAgainstSnapshotter(context.Background(), snapshotterFromChain(chain), chain); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("missing_snapshot", func(t *testing.T) {
		f := snapshotterFromChain(chain)
		delete(f.infos, chain[1].String())
		err := verifyChainAgainstSnapshotter(context.Background(), f, chain)
		if !errors.Is(err, errdefs.ErrNotFound) {
			t.Fatalf("err = %v, want wraps ErrNotFound", err)
		}
	})

	t.Run("wrong_parent", func(t *testing.T) {
		f := snapshotterFromChain(chain)
		f.infos[chain[1].String()] = snapshots.Info{
			Name:   chain[1].String(),
			Parent: d("not-the-parent").String(),
		}
		err := verifyChainAgainstSnapshotter(context.Background(), f, chain)
		if !errors.Is(err, errLayerChainMismatch) {
			t.Fatalf("err = %v, want wraps errLayerChainMismatch", err)
		}
	})

	t.Run("base_has_nonempty_parent", func(t *testing.T) {
		f := snapshotterFromChain(chain)
		f.infos[chain[0].String()] = snapshots.Info{
			Name:   chain[0].String(),
			Parent: "uh-oh",
		}
		err := verifyChainAgainstSnapshotter(context.Background(), f, chain)
		if !errors.Is(err, errLayerChainMismatch) {
			t.Fatalf("err = %v, want wraps errLayerChainMismatch", err)
		}
	})
}

// manifestForDiffIDs builds an OCI manifest with one Descriptor per
// diff_id. Layer Digests in the manifest are derived from a separate
// namespace so a positional confusion of Digest with DiffID is
// detectable in the assertions below.
func manifestForDiffIDs(diffIDs []digest.Digest) ocispec.Manifest {
	layers := make([]ocispec.Descriptor, len(diffIDs))
	for i := range diffIDs {
		layers[i] = ocispec.Descriptor{
			Digest:    d("blob-" + diffIDs[i].String()),
			MediaType: ocispec.MediaTypeImageLayerGzip,
			Size:      int64(1024 * (i + 1)),
		}
	}
	return ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Layers:    layers,
	}
}

// mountsFromTopDownPaths wraps paths in a single overlay mount option.
func mountsFromTopDownPaths(paths []string) []mount.Mount {
	return []mount.Mount{{
		Type:    "overlay",
		Source:  "overlay",
		Options: []string{"lowerdir=" + strings.Join(paths, ":")},
	}}
}

func TestContainerdLayerPaths(t *testing.T) {
	const imgName = "test-image"

	// Five-layer image with the canonical empty-layer DiffID in the
	// middle, exercising a historical failure mode.
	diffIDs := []digest.Digest{
		d("base"),
		d("apt-deps"),
		digest.Digest(canonicalEmptyDiffID),
		d("rails"),
		d("entrypoint"),
	}
	manifest := manifestForDiffIDs(diffIDs)
	topDownPaths := []string{
		"/snap/path-entrypoint",
		"/snap/path-rails",
		"/snap/path-canonical-empty",
		"/snap/path-apt-deps",
		"/snap/path-base",
	}
	chain := computeChainIDs(diffIDs)
	snap := snapshotterFromChain(chain)

	t.Run("happy_path", func(t *testing.T) {
		got, err := containerdLayerPaths(context.Background(), snap, imgName, diffIDs, manifest, mountsFromTopDownPaths(topDownPaths))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got) != len(diffIDs) {
			t.Fatalf("len = %d, want %d", len(got), len(diffIDs))
		}
		for i, want := range []struct {
			diffID digest.Digest
			path   string
		}{
			{diffIDs[0], "/snap/path-base"},
			{diffIDs[1], "/snap/path-apt-deps"},
			{diffIDs[2], "/snap/path-canonical-empty"},
			{diffIDs[3], "/snap/path-rails"},
			{diffIDs[4], "/snap/path-entrypoint"},
		} {
			if got[i].DiffID != want.diffID.String() {
				t.Errorf("[%d] DiffID = %q, want %q", i, got[i].DiffID, want.diffID)
			}
			if got[i].Path != want.path {
				t.Errorf("[%d] Path = %q, want %q", i, got[i].Path, want.path)
			}
			if got[i].Digest != manifest.Layers[i].Digest.String() {
				t.Errorf("[%d] Digest = %q, want %q", i, got[i].Digest, manifest.Layers[i].Digest)
			}
			if got[i].Digest == got[i].DiffID {
				t.Errorf("[%d] Digest == DiffID == %q; manifest digest must differ from diff_id", i, got[i].Digest)
			}
		}
	})

	t.Run("count_mismatch_paths_too_few", func(t *testing.T) {
		_, err := containerdLayerPaths(context.Background(), snap, imgName, diffIDs, manifest, mountsFromTopDownPaths(topDownPaths[:3]))
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})

	t.Run("count_mismatch_paths_too_many", func(t *testing.T) {
		extra := append([]string{}, topDownPaths...)
		extra = append(extra, "/snap/path-spurious-upper")
		_, err := containerdLayerPaths(context.Background(), snap, imgName, diffIDs, manifest, mountsFromTopDownPaths(extra))
		if !errors.Is(err, errLayerCountMismatch) {
			t.Fatalf("err = %v, want wraps errLayerCountMismatch", err)
		}
	})

	t.Run("empty_diff_ids", func(t *testing.T) {
		_, err := containerdLayerPaths(context.Background(), snap, imgName, nil, manifest, nil)
		if err == nil {
			t.Fatal("want error for empty diff_ids, got nil")
		}
	})

	t.Run("manifest_short_keeps_diffid_path_drops_digest", func(t *testing.T) {
		shortManifest := manifestForDiffIDs(diffIDs[:3])
		got, err := containerdLayerPaths(context.Background(), snap, imgName, diffIDs, shortManifest, mountsFromTopDownPaths(topDownPaths))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for i := range got {
			if got[i].DiffID == "" {
				t.Errorf("[%d] DiffID is empty", i)
			}
			if got[i].Path == "" {
				t.Errorf("[%d] Path is empty", i)
			}
			if got[i].Digest != "" {
				t.Errorf("[%d] Digest = %q, want empty when manifest is short", i, got[i].Digest)
			}
		}
	})

	t.Run("snapshotter_chain_mismatch", func(t *testing.T) {
		badSnap := snapshotterFromChain(chain)
		badSnap.infos[chain[2].String()] = snapshots.Info{
			Name:   chain[2].String(),
			Parent: d("not-the-parent").String(),
		}
		_, err := containerdLayerPaths(context.Background(), badSnap, imgName, diffIDs, manifest, mountsFromTopDownPaths(topDownPaths))
		if !errors.Is(err, errLayerChainMismatch) {
			t.Fatalf("err = %v, want wraps errLayerChainMismatch", err)
		}
	})

	t.Run("never_emits_wrong_pair", func(t *testing.T) {
		// Invariant: no LayerPath.Digest should ever equal any DiffID.
		// The desync we guard against took exactly that shape.
		got, err := containerdLayerPaths(context.Background(), snap, imgName, diffIDs, manifest, mountsFromTopDownPaths(topDownPaths))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		diffIDSet := make(map[string]struct{}, len(diffIDs))
		for _, x := range diffIDs {
			diffIDSet[x.String()] = struct{}{}
		}
		for i, lp := range got {
			if _, hit := diffIDSet[lp.Digest]; hit {
				t.Errorf("[%d] LayerPath.Digest = %q is also a DiffID; pairing desync", i, lp.Digest)
			}
		}
	})
}
