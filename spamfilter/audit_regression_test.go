package spamfilter

import (
	"fmt"
	"runtime"
	"testing"
	"unsafe"
)

// TestAuditProfileResistsDecoyEvasion verifies that sending 64 distinct decoy
// files before a template spam flood cannot fill the template slots and evade
// ReasonPublisherTemplate detection.
func TestAuditProfileResistsDecoyEvasion(t *testing.T) {
	p := &Profile{}
	for i := range 64 {
		p.Add(Record{
			Name: fmt.Sprintf("decoy%d alpha%d beta%d gamma%d.bin", i, i, i, i),
			Size: uint64(500_000 + i*10_000),
		})
	}
	for i := range 500 {
		p.Add(Record{
			Name: fmt.Sprintf("title%d full crack keygen.zip", i),
			Size: uint64(1_500_000 + i),
		})
	}
	got := p.Reasons()
	if !hasReason(got, ReasonPublisherTemplate) {
		t.Fatalf("64 decoys + 500 template files: reasons=%v, want %s", got, ReasonPublisherTemplate)
	}
}

// TestAuditProfileCompactFootprint verifies that Profile holds no per-session
// template maps or cloned strings, keeping memory per session tiny and bounded.
func TestAuditProfileCompactFootprint(t *testing.T) {
	if sz := unsafe.Sizeof(Profile{}); sz > 512 {
		t.Fatalf("sizeof(Profile) = %d, want <= 512", sz)
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	const nProfiles = 1000
	profiles := make([]Profile, nProfiles)
	for i := range profiles {
		for j := range 80 {
			profiles[i].Add(Record{
				Name: fmt.Sprintf("w%d s%d a%d b%d.bin", j, j%70, j%70, j%70),
				Size: 1_500_000,
			})
		}
	}

	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(profiles)

	var retained int64
	if after.HeapAlloc > before.HeapAlloc {
		retained = int64(after.HeapAlloc - before.HeapAlloc)
	}
	// 1000 pointer-free Profiles of ~272 bytes should retain well under 1 MiB.
	if retained > 2<<20 {
		t.Fatalf("1000 profiles retained %d bytes (> 2 MiB); Profile still allocates per-session maps/strings", retained)
	}
}
