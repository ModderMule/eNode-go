package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAuditRegressionAdminSecurityHeadersProxyAndScrub pins:
// 1. CF-Connecting-IP / Via / X-Forwarded-Proto disqualify IsLocalRequest;
// 2. X-Frame-Options & CSP headers are set;
// 3. Unauthenticated public /stats.json scrubs internal URLs and raw backend errors.
func TestAuditRegressionAdminSecurityHeadersProxyAndScrub(t *testing.T) {
	// 1. Extra proxy headers must disqualify loopback.
	for _, hdr := range []string{"CF-Connecting-IP", "Via", "X-Forwarded-Proto", "True-Client-IP"} {
		r := httptest.NewRequest(http.MethodGet, "http://localhost:4560/api/accounts", nil)
		r.RemoteAddr = "127.0.0.1:12345"
		r.Header.Set(hdr, "something")
		if IsLocalRequest(r) {
			t.Fatalf("IsLocalRequest returned true despite %s header", hdr)
		}
	}

	// 2 & 3. Public unauthenticated /stats.json must scrub URLs/errors and include security headers.
	s := New(Config{BindIP: "0.0.0.0", Port: 8080}, StaticInfo{Name: "srv"}, func() LiveStats {
		return LiveStats{
			CountsError: "dial tcp 10.0.0.5:3306: secret db host",
			StorageAlerts: []StorageAlert{
				{Name: "MySQL", Message: "down", Error: "access denied for user 'root'@'10.0.0.5'"},
			},
			Meta: []MetaNetworkStats{
				{Network: "torrent", URL: "http://internal-crawler:8888", LastError: "dial tcp 10.0.0.9:8888: refused"},
			},
			ServerSearch: &ServerSearchStats{
				Peers: []ServerSearchPeerStats{
					{URL: "https://internal-peer:4673", LastError: "tls: bad cert at 10.0.0.8"},
				},
			},
		}
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://localhost:4560/stats.json", nil)
	req.RemoteAddr = "203.0.113.50:50000" // non-loopback, no credentials
	s.http.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("got status %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY (got %q)", rec.Header().Get("X-Frame-Options"))
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing Content-Security-Policy header")
	}
	body := rec.Body.String()
	for _, secret := range []string{"internal-crawler", "internal-peer", "10.0.0.5", "10.0.0.9", "10.0.0.8"} {
		if strings.Contains(body, secret) {
			t.Fatalf("public /stats.json leaked internal detail %q: %s", secret, body)
		}
	}

	// Loopback operator still gets full URLs and error strings.
	recLocal := httptest.NewRecorder()
	reqLocal := httptest.NewRequest(http.MethodGet, "http://localhost:4560/stats.json", nil)
	reqLocal.RemoteAddr = "127.0.0.1:50000"
	s.http.Handler.ServeHTTP(recLocal, reqLocal)
	var st LiveStats
	if err := json.Unmarshal(recLocal.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Meta) != 1 || st.Meta[0].URL != "http://internal-crawler:8888" {
		t.Fatalf("loopback stats lost internal URL: %+v", st.Meta)
	}
}
