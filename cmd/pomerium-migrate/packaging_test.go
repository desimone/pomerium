package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReleasePackaging_S8_IncludesPomeriumMigrate(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	require.NoError(t, err)

	releaseDockerfiles := []string{
		".github/Dockerfile-release",
		".github/Dockerfile-release-nonroot",
		".github/Dockerfile-release-debug",
		".github/Dockerfile-release-debug-nonroot",
	}
	for _, rel := range releaseDockerfiles {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		body := string(raw)
		require.Contains(t, body, "COPY pomerium-migrate /bin/", "%s must include pomerium-migrate", rel)
		for line := range strings.SplitSeq(body, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "FROM ") && strings.Contains(trimmed, "@sha256:") {
				beforeDigest, _, _ := strings.Cut(trimmed, "@sha256:")
				require.Contains(t, beforeDigest, ":", "%s FROM pin must retain readable tag beside digest: %s", rel, trimmed)
			}
		}
	}

	goreleaserFiles := []string{
		".github/goreleaser.yaml",
		".github/goreleaser-mac.yaml",
	}
	for _, rel := range goreleaserFiles {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		body := string(raw)
		require.Contains(t, body, "id: pomerium-migrate", "%s must build pomerium-migrate", rel)
		require.Contains(t, body, "main: ./cmd/pomerium-migrate", "%s must point to ./cmd/pomerium-migrate", rel)
		require.Contains(t, body, "- pomerium-migrate", "%s must archive/package pomerium-migrate", rel)
	}

	for _, rel := range []string{"Makefile", ".github/workflows/docker-main.yaml"} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		require.NoError(t, err)
		require.Contains(t, string(raw), "pomerium-migrate", "%s must build/stage pomerium-migrate", rel)
	}

	// Prove CGO_ENABLED=0 build succeeds and emits a version string.
	binPath := filepath.Join(t.TempDir(), "pomerium-migrate")
	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/pomerium-migrate")
	buildCmd.Dir = root
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	buildOut, err := buildCmd.CombinedOutput()
	require.NoError(t, err, "build pomerium-migrate failed: %s", string(buildOut))

	verOut, err := exec.Command(binPath, "--version").CombinedOutput()
	require.NoError(t, err, "--version failed: %s", string(verOut))
	require.NotEmpty(t, strings.TrimSpace(string(verOut)))
}
