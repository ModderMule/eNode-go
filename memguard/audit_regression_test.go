package memguard

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"enode/config"
)

// TestAuditRegressionCgroupV2Hierarchy verifies cgroup v2 reads the process's
// actual /proc/self/cgroup path (and walks ancestors for the tightest limit)
// instead of only checking root /sys/fs/cgroup/memory.max.
func TestAuditRegressionCgroupV2Hierarchy(t *testing.T) {
	root := t.TempDir()
	// Root says "max", parent slice has 2 GiB, service unit has 512 MiB.
	if err := os.WriteFile(filepath.Join(root, "memory.max"), []byte("max\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sliceDir := filepath.Join(root, "system.slice")
	svcDir := filepath.Join(sliceDir, "enode.service")
	if err := os.MkdirAll(svcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sliceDir, "memory.max"), []byte("2147483648\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, "memory.max"), []byte("536870912\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	procCgroup := "0::/system.slice/enode.service\n"
	got := readCgroupV2Limit(procCgroup, root)
	if got != 536870912 {
		t.Fatalf("readCgroupV2Limit = %d, want 536870912 (512 MiB)", got)
	}
}

// TestAuditRegressionZeroShedWarningBackoff verifies repeated 0-byte sheds do
// not spam warnings every second.
func TestAuditRegressionZeroShedWarningBackoff(t *testing.T) {
	enabled := true
	g := New(config.MemoryConfig{Enabled: &enabled, LimitBytes: 100 << 20, ShedAtPercent: 80, KeepPercent: 50})
	now := time.Now()
	g.now = func() time.Time { return now }
	g.liveHeap = func() int64 { return 90 << 20 }
	g.setLimit = func(v int64) int64 { return v }
	g.setGC = func(v int) int { return v }
	g.mu.Lock()
	g.applyLocked()
	g.mu.Unlock()

	var warns int
	g.warnf = func(string, ...any) { warns++ }

	// 10 consecutive Check() calls 2 seconds apart with 0 sheddable bytes.
	for range 10 {
		g.Check()
		now = now.Add(2 * time.Second)
	}
	if warns > 2 {
		t.Fatalf("0-byte shed spammed %d warnings in 20s (want <= 2)", warns)
	}
}
