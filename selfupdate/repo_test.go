package selfupdate

import (
	"strings"
	"testing"
)

func TestReleaseRepoDefaultsToForkAndNeverUsesUpstreamGlobal(t *testing.T) {
	t.Setenv(UpdateRepoEnv, "")
	got := ReleaseRepo()
	if got != "mihaiturcu/artex-ultra" {
		t.Fatalf("ReleaseRepo() = %q, want mihaiturcu/artex-ultra", got)
	}
	if strings.Contains(got, "jiwoochris/artex-global") {
		t.Fatal("self-update must never pull binaries from jiwoochris/artex-global")
	}
	if strings.Contains(latestReleaseURL(), "jiwoochris/artex-global") {
		t.Fatalf("latest release URL still points at upstream: %s", latestReleaseURL())
	}
	if !strings.Contains(latestReleaseURL(), "mihaiturcu/artex-ultra") {
		t.Fatalf("latest release URL = %s, want mihaiturcu/artex-ultra", latestReleaseURL())
	}
}

func TestReleaseRepoIgnoresUpstreamGlobalOverride(t *testing.T) {
	t.Setenv(UpdateRepoEnv, "jiwoochris/artex-global")
	if got := ReleaseRepo(); got != "mihaiturcu/artex-ultra" {
		t.Fatalf("upstream override must be ignored, got %q", got)
	}
}

func TestReleaseRepoHonorsSafeOverride(t *testing.T) {
	t.Setenv(UpdateRepoEnv, "example/other-fork")
	if got := ReleaseRepo(); got != "example/other-fork" {
		t.Fatalf("ReleaseRepo() = %q, want configured override", got)
	}
}
