package metaapi

import (
	"context"
	"encoding/base64"
	"sync/atomic"
	"testing"
	"time"

	"enode/accounts"
	"enode/storage"
)

func TestPart3BearerSessionCacheAndInvalidation(t *testing.T) {
	ctx := context.Background()
	store := &countingAccountStore{AccountStore: storage.NewMemoryEngine()}
	accts, err := accounts.New(accounts.Config{
		PublicURL:         "https://example.test",
		AllowRegistration: true,
		SessionTTL:        24 * time.Hour,
		MinPasswordLength: 8,
	}, store, accounts.Registry{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	acct, err := accts.Register(ctx, "alice", "alice@example.test", "secretpass123")
	if err != nil {
		t.Fatal(err)
	}
	token, _, _, err := accts.Login(ctx, "alice", "secretpass123", "test")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(ServiceConfig{PerIPPerMinute: 1000, PerAccountPerMinute: 1000, RequestsPerMinute: 1000}, NewFetcher(nil, time.Second, 1<<20, 1<<20, time.Minute, time.Minute), accts)

	store.sessionLookups.Store(0)
	store.accountByIDLookups.Store(0)
	authHeader := "Bearer " + token
	for range 10 {
		got, err := svc.Authorize(ctx, authHeader, "198.51.100.1")
		if err != nil || got.ID != acct.ID {
			t.Fatalf("Authorize failed: acct=%+v err=%v", got, err)
		}
	}
	sessHits := store.sessionLookups.Load()
	acctHits := store.accountByIDLookups.Load()

	// Disable account -> cache must be invalidated immediately.
	if err := accts.SetDisabled(ctx, acct.ID, true); err != nil {
		t.Fatal(err)
	}
	_, disabledErr := svc.Authorize(ctx, authHeader, "198.51.100.1")

	// Re-enable, warm cache again, then Logout -> bearer cache must be evicted immediately.
	if err := accts.SetDisabled(ctx, acct.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Authorize(ctx, authHeader, "198.51.100.1"); err != nil {
		t.Fatalf("Authorize after re-enable failed: %v", err)
	}
	if err := accts.Logout(ctx, token); err != nil {
		t.Fatal(err)
	}
	_, loggedOutErr := svc.Authorize(ctx, authHeader, "198.51.100.1")

	t.Logf("input: 10 Bearer Authorize calls + SetDisabled + Logout; output: sessLookups=%d acctLookups=%d disabledErr=%v loggedOutErr=%v",
		sessHits, acctHits, disabledErr, loggedOutErr)
	if sessHits != 1 || acctHits != 1 {
		t.Fatalf("expected 1 DB session + 1 account lookup for 10 cached calls, got sess=%d acct=%d", sessHits, acctHits)
	}
	if disabledErr == nil {
		t.Fatal("disabled account was still authorized from stale bearer cache")
	}
	if loggedOutErr == nil {
		t.Fatal("logged-out token was still authorized from stale bearer cache")
	}
}

func TestPart3BasicCacheNormalizedAndInvalidated(t *testing.T) {
	ctx := context.Background()
	store := &countingAccountStore{AccountStore: storage.NewMemoryEngine()}
	accts, err := accounts.New(accounts.Config{
		PublicURL:         "https://example.test",
		AllowRegistration: true,
		SessionTTL:        24 * time.Hour,
		MinPasswordLength: 8,
	}, store, accounts.Registry{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	acct, err := accts.Register(ctx, "bob", "bob@example.test", "secretpass123")
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(ServiceConfig{PerIPPerMinute: 1000, PerAccountPerMinute: 1000, RequestsPerMinute: 1000}, NewFetcher(nil, time.Second, 1<<20, 1<<20, time.Minute, time.Minute), accts)

	store.accountByUserLookups.Store(0)
	store.accountByIDLookups.Store(0)
	hdr1 := "Basic " + base64.StdEncoding.EncodeToString([]byte("Bob:secretpass123"))
	hdr2 := "Basic " + base64.StdEncoding.EncodeToString([]byte("  bob  :secretpass123"))
	for _, h := range []string{hdr1, hdr2, hdr1} {
		if _, err := svc.Authorize(ctx, h, "198.51.100.2"); err != nil {
			t.Fatalf("Basic Authorize failed: %v", err)
		}
	}
	byUser := store.accountByUserLookups.Load()
	byID := store.accountByIDLookups.Load()

	// Disable account -> basic cached Account must be invalidated immediately.
	if err := accts.SetDisabled(ctx, acct.ID, true); err != nil {
		t.Fatal(err)
	}
	_, disabledErr := svc.Authorize(ctx, hdr1, "198.51.100.2")

	t.Logf("input: 3 Basic calls with mixed-case/padded usernames + SetDisabled; output: byUser=%d byID=%d disabledErr=%v",
		byUser, byID, disabledErr)
	if byUser != 1 || byID != 0 {
		t.Fatalf("expected 1 username lookup and 0 byID lookups on warm Basic cache, got byUser=%d byID=%d", byUser, byID)
	}
	if disabledErr == nil {
		t.Fatal("disabled account was still authorized from stale Basic cache")
	}
}

type countingAccountStore struct {
	storage.AccountStore
	sessionLookups       atomic.Int64
	accountByIDLookups   atomic.Int64
	accountByUserLookups atomic.Int64
}

func (c *countingAccountStore) SessionByTokenHash(ctx context.Context, hash []byte) (storage.AccountSession, error) {
	c.sessionLookups.Add(1)
	return c.AccountStore.SessionByTokenHash(ctx, hash)
}

func (c *countingAccountStore) AccountByID(ctx context.Context, id uint64) (storage.Account, error) {
	c.accountByIDLookups.Add(1)
	return c.AccountStore.AccountByID(ctx, id)
}

func (c *countingAccountStore) AccountByUsername(ctx context.Context, username string) (storage.Account, error) {
	c.accountByUserLookups.Add(1)
	return c.AccountStore.AccountByUsername(ctx, username)
}
