package accounts

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"enode/storage"
)

func TestPart3PortalAccountMemoizedAndRegisterNoDoubleArgon2(t *testing.T) {
	store := &countingPortalStore{AccountStore: storage.NewMemoryEngine()}
	svc, err := New(Config{
		PublicURL:         "https://example.test",
		AllowRegistration: true,
		SessionTTL:        24 * time.Hour,
		MinPasswordLength: 8,
	}, store, Registry{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	web := NewWeb(svc, PortalConfig{ServerName: "TestNode"})
	handler := web.Handler()

	// 1. Fetch register page to obtain CSRF cookie.
	getReg := httptest.NewRequest(http.MethodGet, "/account/register", nil)
	rwReg := httptest.NewRecorder()
	handler.ServeHTTP(rwReg, getReg)
	var csrfVal string
	for _, c := range rwReg.Result().Cookies() {
		if c.Name == csrfCookie {
			csrfVal = c.Value
		}
	}
	if csrfVal == "" {
		t.Fatal("missing CSRF cookie on GET /account/register")
	}

	// 2. POST /account/register: must create session via CreateSessionForAccount
	// without calling AccountByUsername (i.e. no redundant Argon2id Login pass).
	store.byUsername.Store(0)
	form := url.Values{
		csrfField:   {csrfVal},
		"username":  {"charlie"},
		"email":     {"charlie@example.test"},
		"password":  {"strongpassword123"},
		"password2": {"strongpassword123"},
	}
	postReg := httptest.NewRequest(http.MethodPost, "/account/register", strings.NewReader(form.Encode()))
	postReg.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReg.AddCookie(&http.Cookie{Name: csrfCookie, Value: csrfVal})
	rwPost := httptest.NewRecorder()
	handler.ServeHTTP(rwPost, postReg)
	regByUserCalls := store.byUsername.Load()

	var sessCookie *http.Cookie
	for _, c := range rwPost.Result().Cookies() {
		if c.Name == sessionCookie {
			sessCookie = c
		}
	}
	if rwPost.Code != http.StatusSeeOther || sessCookie == nil {
		t.Fatalf("register failed: status=%d sessionCookie=%v", rwPost.Code, sessCookie)
	}

	// 3. GET /account with session cookie: middleware memoizes w.Account(r) so
	// handleAccount + Render together perform only 1 SessionByTokenHash lookup.
	store.byToken.Store(0)
	getAcct := httptest.NewRequest(http.MethodGet, "/account", nil)
	getAcct.AddCookie(sessCookie)
	rwAcct := httptest.NewRecorder()
	handler.ServeHTTP(rwAcct, getAcct)
	acctTokenLookups := store.byToken.Load()

	t.Logf("input: POST /account/register + GET /account; output: registerStatus=%d registerByUsernameCalls=%d accountStatus=%d accountSessionLookups=%d",
		rwPost.Code, regByUserCalls, rwAcct.Code, acctTokenLookups)
	if regByUserCalls != 0 {
		t.Fatalf("POST /account/register triggered %d AccountByUsername calls (redundant Login/Argon2id), want 0", regByUserCalls)
	}
	if rwAcct.Code != http.StatusOK {
		t.Fatalf("GET /account status=%d, want 200", rwAcct.Code)
	}
	if acctTokenLookups != 1 {
		t.Fatalf("GET /account performed %d SessionByTokenHash lookups, want 1", acctTokenLookups)
	}
}

type countingPortalStore struct {
	storage.AccountStore
	byUsername atomic.Int64
	byToken    atomic.Int64
}

func (c *countingPortalStore) AccountByUsername(ctx context.Context, username string) (storage.Account, error) {
	c.byUsername.Add(1)
	return c.AccountStore.AccountByUsername(ctx, username)
}

func (c *countingPortalStore) SessionByTokenHash(ctx context.Context, tokenHash []byte) (storage.AccountSession, error) {
	c.byToken.Add(1)
	return c.AccountStore.SessionByTokenHash(ctx, tokenHash)
}
