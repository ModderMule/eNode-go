package ratelimit

import (
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestAuditRegressionClientIPTrustedProxyAndRightToLeft pins:
//  1. Direct non-proxy peers cannot spoof X-Forwarded-For;
//  2. Behind a loopback/private proxy, right-to-left parsing ignores attacker-prepended
//     leftmost X-Forwarded-For entries;
//  3. Garbage / 32 KiB / newline-injected X-Forwarded-For headers are never returned.
func TestAuditRegressionClientIPTrustedProxyAndRightToLeft(t *testing.T) {
	// 1. Direct public client tries to spoof X-Forwarded-For.
	r1 := &http.Request{RemoteAddr: "203.0.113.5:5555", Header: http.Header{}}
	r1.Header.Set("X-Forwarded-For", "198.51.100.99")
	if got := ClientIP(r1, true); got != "203.0.113.5" {
		t.Fatalf("direct public peer spoofed XFF: got %q, want 203.0.113.5", got)
	}

	// 2. Client behind loopback proxy spoofs leftmost entry.
	r2 := &http.Request{RemoteAddr: "127.0.0.1:4321", Header: http.Header{}}
	r2.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.7")
	if got := ClientIP(r2, true); got != "203.0.113.7" {
		t.Fatalf("leftmost XFF trusted over proxy-appended IP: got %q, want 203.0.113.7", got)
	}

	// 3. Two-hop private proxy chain (nginx -> haproxy -> enode).
	r3 := &http.Request{RemoteAddr: "10.0.0.2:4321", Header: http.Header{}}
	r3.Header.Set("X-Forwarded-For", "9.9.9.9, 203.0.113.8, 10.0.0.1")
	if got := ClientIP(r3, true); got != "203.0.113.8" {
		t.Fatalf("multi-hop proxy XFF wrong: got %q, want 203.0.113.8", got)
	}

	// 4. Garbage / log-injection payload in XFF must never be returned verbatim.
	r4 := &http.Request{RemoteAddr: "127.0.0.1:4321", Header: http.Header{}}
	r4.Header.Set("X-Forwarded-For", strings.Repeat("A", 1024)+"\nfake log")
	if got := ClientIP(r4, true); got != "127.0.0.1" {
		t.Fatalf("invalid XFF was not rejected: got %q", got)
	}
}

// TestAuditRegressionLimiterBoundedAndValueBuckets verifies that ratelimit.Limiter:
// 1. stores value structs in buckets (not *bucket heap pointers);
// 2. enforces a hard entry cap under a spoofed-IP flood within one idle window.
func TestAuditRegressionLimiterBoundedAndValueBuckets(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := NewWithClock(10, func() time.Time { return now })

	if elemKind := reflect.TypeOf(l.buckets).Elem().Kind(); elemKind != reflect.Struct {
		t.Errorf("Limiter.buckets elem kind = %v, want struct (not pointer)", elemKind)
	}

	for i := range 80_000 {
		l.Allow(fmt.Sprintf("10.%d.%d.%d", (i>>16)&255, (i>>8)&255, i&255))
	}
	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n > 65536 {
		t.Fatalf("Limiter.buckets grew to %d entries (> 65536 hard cap)", n)
	}
}
