package netfilter

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestAuditRegressionZeroPrefixRejected verifies /0 and 0.0.0.0 netmask entries
// are rejected rather than blocking the entire IPv4 internet.
func TestAuditRegressionZeroPrefixRejected(t *testing.T) {
	for _, line := range []string{
		"0.0.0.0/0 , 0 , typo",
		"10.0.0.0/0 , 0 , typo",
		"10.0.0.0/0.0.0.0 , 0 , typo",
		"0.0.0.0/0.0.0.0 , 0 , typo",
	} {
		if _, _, ok := parseIPFilterLine(line); ok {
			t.Fatalf("parseIPFilterLine(%q) accepted /0 or 0.0.0.0 netmask that blocks all IPv4", line)
		}
	}
}

// TestAuditRegressionIPFilterReloadInPlaceSameCount verifies an in-place edit
// with unchanged range count is detected and reloaded.
func TestAuditRegressionIPFilterReloadInPlaceSameCount(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ipfilter.dat")
	if err := os.WriteFile(path, []byte("1.2.3.4 , 0 , first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := New(context.Background(), Config{IPFilterEnabled: true, IPFilterFile: path, IPFilterMinLevel: 127})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, _ := f.Blocked(net.IPv4(1, 2, 3, 4)); !ok {
		t.Fatal("baseline: 1.2.3.4 should be blocked")
	}
	// Replace with a different single IP (same Parsed=1, Len=1).
	if err := os.WriteFile(path, []byte("5.6.7.8 , 0 , second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.reloadIPFilterOnce()
	if ok, _ := f.Blocked(net.IPv4(5, 6, 7, 8)); !ok {
		t.Fatal("in-place edit with unchanged range count was skipped by reload")
	}
	if ok, _ := f.Blocked(net.IPv4(1, 2, 3, 4)); ok {
		t.Fatal("old IP 1.2.3.4 remained blocked after reload")
	}
}

// TestAuditRegressionIPFilterPointerFreeSpans verifies IPFilter stores its hot
// binary-search range table as pointer-free 8-byte {lo, hi uint32} spans with
// descriptions split out and interned.
func TestAuditRegressionIPFilterPointerFreeSpans(t *testing.T) {
	var sb strings.Builder
	descs := []string{"Bogon Range", "Spamhaus DROP", "Anti-P2P", "Scanner"}
	// 10,000 disjoint single-IP entries separated by 2 so none merge.
	for i := range 10_000 {
		ip := uint32(10<<24) + uint32(i*2)
		fmt.Fprintf(&sb, "%d.%d.%d.%d , 0 , %s\n", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip), descs[i%len(descs)])
	}
	f, err := ParseIPFilter(strings.NewReader(sb.String()), 100)
	if err != nil {
		t.Fatalf("ParseIPFilter: %v", err)
	}
	if f.Len() != 10_000 {
		t.Fatalf("Len() = %d, want 10000", f.Len())
	}
	if ok, desc := f.Blocked(net.IPv4(10, 0, 0, 2)); !ok || !strings.Contains(desc, "Spamhaus DROP") {
		t.Fatalf("Blocked(10.0.0.2) = %v %q, want true + Spamhaus DROP", ok, desc)
	}
	if ok, _ := f.Blocked(net.IPv4(10, 0, 0, 1)); ok {
		t.Fatal("Blocked(10.0.0.1) = true, want false")
	}

	// Verify the primary range slice holds pointer-free 8-byte {lo, hi} structs.
	rt := reflect.TypeOf(*f)
	foundCompact := false
	for i := range rt.NumField() {
		ft := rt.Field(i).Type
		if ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct && ft.Elem().Size() == 8 {
			foundCompact = true
			break
		}
	}
	if !foundCompact {
		t.Fatal("IPFilter does not store pointer-free 8-byte {lo, hi} spans for binary search")
	}
}
