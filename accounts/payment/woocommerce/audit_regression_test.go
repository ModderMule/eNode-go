package woocommerce

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"enode/storage"
)

// TestAuditRegressionFetchMetadataAndDetectRestRoute pins:
// 1. Fetch rejects an order missing _enode_payment_id or with a mismatched OrderKey;
// 2. A transient HTTP 500 during detectRestRoute does not permanently lock restRoute=false.
func TestAuditRegressionFetchMetadataAndDetectRestRoute(t *testing.T) {
	var failFirst atomic.Bool
	failFirst.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wp-json/wc/v3/orders" && failFirst.Swap(false) {
			http.Error(w, "temporary overload", http.StatusInternalServerError)
			return
		}
		// Unrouted /wp-json/ returns plain HTML 404.
		if r.URL.Path == "/wp-json/wc/v3/orders" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("<html>404</html>"))
			return
		}
		if r.URL.Query().Get("rest_route") == "/wc/v3/orders/77" {
			_ = json.NewEncoder(w).Encode(order{
				ID:       77,
				OrderKey: "wc_order_DIFFERENT",
				Status:   "completed",
				Total:    "5.00",
				Currency: "EUR",
				// Missing _enode_payment_id!
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	p, err := New(Config{
		StoreURL:           srv.URL,
		ConsumerKey:        "ck_test",
		ConsumerSecret:     "cs_test",
		AllowInsecureStore: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	// First call hits transient 500 during detectRestRoute: must NOT lock p.detected=true!
	p.detectRestRoute(context.Background())
	p.mu.Lock()
	detectedAfter500 := p.detected
	p.mu.Unlock()
	if detectedAfter500 {
		t.Fatal("transient HTTP 500 permanently locked detectRestRoute as detected=true, restRoute=false")
	}

	// Second detect sees HTML 404 on /wp-json/ and switches to ?rest_route=.
	p.detectRestRoute(context.Background())
	p.mu.Lock()
	restRoute := p.restRoute
	p.mu.Unlock()
	if !restRoute {
		t.Fatal("detectRestRoute failed to switch to ?rest_route= after transient 500 recovered")
	}

	// Fetch must reject order missing _enode_payment_id (and mismatched OrderKey).
	_, err = p.Fetch(context.Background(), storage.Payment{ID: 42, ExternalID: "77", ExternalKey: "wc_order_EXPECTED"})
	if err == nil {
		t.Fatal("Fetch accepted order missing _enode_payment_id and with mismatched OrderKey")
	}
}
