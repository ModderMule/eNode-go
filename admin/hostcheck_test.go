package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAdminRefusesRebindingHost drives the whole handler over a real loopback
// socket, as a browser would after a DNS name of an attacker's page was re-pointed
// at 127.0.0.1: Host and Origin agree, and same-origin script may set any header.
func TestAdminRefusesRebindingHost(t *testing.T) {
	cases := []struct {
		name, user, host, method, path string
		want                           int
	}{
		{"rebound name reads accounts", "", "evil.example:4560", "GET", "/api/accounts", 403},
		{"rebound name writes", "", "evil.example:4560", "POST", "/api/accounts/1/disable", 403},
		{"rebound name, credentials set", "root", "evil.example:4560", "GET", "/api/accounts", 401},
		{"rebound name writes, credentials set", "root", "evil.example:4560", "POST", "/api/accounts/1/disable", 401},
		{"name that only starts like localhost", "", "localhost.evil.example", "GET", "/api/accounts", 403},
		{"name that only starts like an address", "", "127.0.0.1.evil.example", "GET", "/api/accounts", 403},
		{"rebound name sees the public status page", "", "evil.example:4560", "GET", "/stats.json", 200},
		{"localhost", "", "localhost:4560", "GET", "/api/accounts", 200},
		{"tunnel on another port", "root", "localhost:9999", "POST", "/api/accounts/1/disable", 200},
		{"IPv4 literal", "", "127.0.0.1:4560", "GET", "/api/accounts", 200},
		{"IPv6 literal", "", "[::1]:4560", "GET", "/api/accounts", 200},
		{"IPv6 literal, default port", "", "[::1]", "GET", "/api/accounts", 200},
	}
	for _, c := range cases {
		pass := ""
		if c.user != "" {
			pass = "s3cret"
		}
		s, fa := newAuthServer(c.user, pass)
		ts := httptest.NewServer(s.http.Handler)
		req, err := http.NewRequest(c.method, ts.URL+c.path, strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = c.host
		if c.method == http.MethodPost {
			req.Header.Set("Origin", "http://"+c.host)
			req.Header.Set(adminWriteHeader, "1")
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		ts.Close()
		t.Logf("input: %s: %s %s Host=%s user=%q output: %d disabled=%v", c.name, c.method, c.path, c.host, c.user, resp.StatusCode, fa.disabled)
		if resp.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.want)
		}
		if c.want != 200 && fa.disabled {
			t.Errorf("%s: the account was changed", c.name)
		}
	}
}
