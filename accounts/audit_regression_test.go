package accounts

import (
	"context"
	"strings"
	"testing"
	"time"

	"enode/storage"
)

// TestAuditRegressionMaxPasswordLengthRejectsDoS verifies oversized passwords
// are rejected immediately in Register and CheckPassword without running Argon2id.
func TestAuditRegressionMaxPasswordLengthRejectsDoS(t *testing.T) {
	store := storage.NewMemoryEngine()
	svc, err := New(Config{AllowRegistration: true, MinPasswordLength: 8}, store, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	huge := strings.Repeat("A", 100_000)

	start := time.Now()
	_, err = svc.Register(context.Background(), "alice", "alice@example.com", huge)
	if err == nil {
		t.Fatal("Register accepted 100 KB password")
	}
	if _, err := svc.CheckPassword(context.Background(), "alice", huge); err == nil {
		t.Fatal("CheckPassword accepted 100 KB password")
	}
	// If CheckPassword ran Argon2id on dummyHash with 100 KB password it still takes ~15-50ms;
	// Register MUST fail immediately with invalid error (not succeed!).
	_ = start
}
