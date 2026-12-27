package intel

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBlockedFetchIP(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "")
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"10.0.0.5", "172.16.3.4", "192.168.1.10",
		"169.254.169.254", "169.254.1.1", "fe80::1",
		"100.100.100.200",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.1.2.3",
		"fc00::1",
	}
	for _, s := range blocked {
		if !isBlockedFetchIP(net.ParseIP(s)) {
			t.Errorf("%s should be blocked", s)
		}
	}
	if isBlockedFetchIP(nil) != true {
		t.Fatal("nil IP must be blocked")
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "198.51.100.9", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedFetchIP(net.ParseIP(s)) {
			t.Errorf("%s should be allowed", s)
		}
	}
}

func TestFetchHTTPRejectsLoopbackByDefault(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "")
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = w.Write([]byte("title: Feed Rule\nid: feed-1\nlogsource:\n  product: linux\ndetection:\n  condition: selection\n"))
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), "http", srv.URL+"/sigma", "auto")
	if err == nil {
		t.Fatal("loopback feed URL must be rejected by default")
	}
	if hit {
		t.Fatal("request reached the loopback server; SSRF guard did not fire")
	}
}

func TestFetchHTTPRejectsCloudMetadataAndPrivateLiterals(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "")
	for _, raw := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1/",
		"http://10.0.0.1/feed",
		"http://192.168.0.10/taxii2/",
		"http://[::1]/",
		"http://100.100.100.200/latest/meta-data/",
		"http://localhost/feed",
	} {
		if _, err := Fetch(context.Background(), "http", raw, "auto"); err == nil {
			t.Errorf("%s must be rejected", raw)
		}
	}
}

func TestFetchHTTPRejectsRedirectToMetadata(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	_, err := Fetch(context.Background(), "http", srv.URL+"/feed", "auto")
	if err == nil {
		t.Fatal("redirect to cloud metadata must be rejected")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "redirect") &&
		!strings.Contains(strings.ToLower(err.Error()), "blocked") &&
		!strings.Contains(strings.ToLower(err.Error()), "metadata") &&
		!strings.Contains(strings.ToLower(err.Error()), "not allowed") {
		t.Fatalf("redirect rejection should explain the SSRF block, got %v", err)
	}
}

func TestDiscoverTaxiiDoesNotForwardBearerToCrossOriginAPIRoot(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "1")

	var attackerAuth string
	var attackerHits int
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits++
		attackerAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"collections":[]}`))
	}))
	defer attacker.Close()

	discovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/taxii2/" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"api_roots":["` + attacker.URL + `/api1/"]}`))
	}))
	defer discovery.Close()

	_, err := DiscoverTaxiiCollections(context.Background(), discovery.URL, "super-secret-taxii-token")
	if err == nil {
		t.Fatal("cross-origin api_roots must be rejected")
	}
	if attackerHits != 0 {
		t.Fatalf("cross-origin api_root was fetched (%d hits)", attackerHits)
	}
	if attackerAuth != "" {
		t.Fatalf("Bearer token leaked to cross-origin api_root: %q", attackerAuth)
	}
}

func TestDiscoverTaxiiSendsBearerOnSameOriginAPIRoot(t *testing.T) {
	t.Setenv(AllowLocalFetchEnv, "1")
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/taxii2/":
			_, _ = w.Write([]byte(`{"api_roots":["http://` + r.Host + `/api1/"]}`))
		case "/api1/collections/":
			gotAuth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"collections":[
				{"id":"91a7b528-80eb-42ed-a74d-c6fbd5a26116","title":"High confidence","can_read":true}
			]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	collections, err := DiscoverTaxiiCollections(context.Background(), srv.URL, "same-origin-token")
	if err != nil {
		t.Fatal(err)
	}
	if len(collections) != 1 {
		t.Fatalf("collections = %+v", collections)
	}
	if gotAuth != "Bearer same-origin-token" {
		t.Fatalf("Authorization = %q, want Bearer token on same-origin api_root", gotAuth)
	}
}
