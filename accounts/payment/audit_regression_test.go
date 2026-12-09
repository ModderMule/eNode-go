package payment

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"testing"
	"time"

	"enode/accounts"
	"enode/storage"
)

type failRevokeOnceStore struct {
	storage.AccountStore
	failNextRevoke bool
}

func (s *failRevokeOnceStore) MarkPaymentRevoked(ctx context.Context, id uint64, at time.Time) (bool, error) {
	if s.failNextRevoke {
		s.failNextRevoke = false
		return false, errors.New("transient db error")
	}
	return s.AccountStore.MarkPaymentRevoked(ctx, id, at)
}

// TestAuditRegressionRefundRevokeOrderingAndDisabledCheckoutAndReturnThrottle pins:
//  1. MarkPaymentRevoked runs BEFORE UpdatePayment(PaymentRefunded) so a transient
//     DB error does not permanently lose the refund revocation on retry;
//  2. Disabled accounts cannot initiate checkout;
//  3. Repeated /return requests are throttled instead of flooding provider.Fetch.
func TestAuditRegressionRefundRevokeOrderingAndDisabledCheckoutAndReturnThrottle(t *testing.T) {
	// 1. MarkPaymentRevoked failure must leave payment retryable so next Reconcile revokes access.
	h := newHarnessWith(t, "refundWindowDays: 14\n")
	wrapped := &failRevokeOnceStore{AccountStore: h.store, failNextRevoke: true}
	h.step.host = &swapStoreHost{Host: h.step.host, store: wrapped}

	acct, p := h.registerAndCheckout("zoe")
	h.payAndCredit(p)
	h.now = h.now.Add(2 * time.Hour)
	h.prov.set(p.ExternalID, storage.PaymentRefunded)

	// First webhook fails transiently on MarkPaymentRevoked.
	if err := h.step.Reconcile(context.Background(), "fake", p.ExternalID); err == nil {
		t.Fatal("expected transient MarkPaymentRevoked error")
	}
	// Retry webhook MUST still revoke access!
	if err := h.step.Reconcile(context.Background(), "fake", p.ExternalID); err != nil {
		t.Fatalf("retry reconcile failed: %v", err)
	}
	got, _ := h.store.PaymentByID(context.Background(), p.ID)
	if got.RevokedAt.IsZero() {
		t.Fatal("transient MarkPaymentRevoked error permanently lost refund revocation because status was already flipped to PaymentRefunded")
	}

	// 2. Disabled account must be blocked from checkout.
	if err := h.svc.SetDisabled(context.Background(), acct.ID, true); err != nil {
		t.Fatal(err)
	}
	beforePays, _ := h.store.PaymentsByAccount(context.Background(), acct.ID, 50)
	resp := h.form("/account/step/payment/", "/account/step/payment/checkout", url.Values{"plan": {"monthly"}, "provider": {"fake"}})
	resp.Body.Close()
	afterPays, _ := h.store.PaymentsByAccount(context.Background(), acct.ID, 50)
	if len(afterPays) != len(beforePays) {
		t.Fatalf("disabled account was allowed to open a new checkout payment (%d -> %d)", len(beforePays), len(afterPays))
	}

	// 3. Repeated /return hits within returnFetchInterval must be throttled.
	h2 := newHarness(t)
	_, p2 := h2.registerAndCheckout("ben")
	beforeFetches := h2.prov.fetches.Load()
	for range 5 {
		r, err := h2.web.Get(h2.base + "/account/step/payment/return?payment=" + strconv.FormatUint(p2.ID, 10))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
	}
	if gotFetches := h2.prov.fetches.Load() - beforeFetches; gotFetches > 1 {
		t.Fatalf("5 immediate /return hits triggered %d provider fetches (want 1, throttled)", gotFetches)
	}
	_ = http.StatusOK
}

type swapStoreHost struct {
	accounts.Host
	store storage.AccountStore
}

func (s *swapStoreHost) Store() storage.AccountStore { return s.store }
