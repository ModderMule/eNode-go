package logging

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestAuditRegressionSetOutputNoTruncateAndRaceFree verifies:
//  1. Calling SetOutput with a smaller MaxSizeMB does not truncate the existing
//     file via a zero-length probe write before any log line is written;
//  2. Concurrent SetOutput and Infof have no data race.
func TestAuditRegressionSetOutputNoTruncateAndRaceFree(t *testing.T) {
	t.Cleanup(func() { _ = SetOutputFile("") })

	dir := t.TempDir()
	path := filepath.Join(dir, "enode.log")
	existing := strings.Repeat("existing-log-line\n", 100)
	if err := os.WriteFile(path, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	// Open with a smaller limit (1 MB is > len(existing), so test a direct limitedFile
	// with maxBytes smaller than existing file size).
	lf := &limitedFile{path: path, maxBytes: 100, marker: "truncated\n"}
	if err := lf.probeOpen(); err != nil {
		t.Fatal(err)
	}
	_ = lf.Close()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != existing {
		t.Fatalf("probeOpen truncated existing log file (got %d bytes, want %d)", len(got), len(existing))
	}

	// Concurrent SetOutput + Infof under -race.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 30 {
			Infof("concurrent log line")
		}
	}()
	go func() {
		defer wg.Done()
		for range 10 {
			_ = SetOutput(path, RotateOptions{MaxSizeMB: 10})
		}
	}()
	wg.Wait()
}
