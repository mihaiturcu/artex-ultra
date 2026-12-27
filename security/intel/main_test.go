package intel

import (
	"os"
	"testing"
)

// Existing fetch tests talk to httptest servers on 127.0.0.1. The SSRF guard
// rejects loopback by default, so the suite opts in here; SSRF cases clear the
// flag themselves when they assert the default deny.
func TestMain(m *testing.M) {
	_ = os.Setenv(AllowLocalFetchEnv, "1")
	os.Exit(m.Run())
}
