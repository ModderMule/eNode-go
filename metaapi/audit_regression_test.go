package metaapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"enode/meta"

	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
)

// TestAuditRegressionHandleCapsPerIPAndErrorStatus verifies GET /caps uses the
// real client IP (not "") and returns HTTP 429 on rate limit instead of 200 {}.
func TestAuditRegressionHandleCapsPerIPAndErrorStatus(t *testing.T) {
	svc := NewService(ServiceConfig{
		MaxMetafileBytes:  1 << 20,
		RequestsPerMinute: 2,
	}, NewFetcher(nil, 0, 1<<20, 1<<20, 0, 0), nil)
	srv, err := NewServer(ServerConfig{HTTPAPI: true}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.limitRequests(srv.httpHandler())

	// Client A exhausts its 2/min quota.
	for i := range 2 {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/caps", nil)
		req.RemoteAddr = "198.51.100.1:1234"
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("client A call %d: got %d, want 200", i+1, rec.Code)
		}
	}
	// 3rd call from client A MUST return 429, NOT 200 {}.
	recA := httptest.NewRecorder()
	reqA := httptest.NewRequest(http.MethodGet, "/caps", nil)
	reqA.RemoteAddr = "198.51.100.1:1234"
	h.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusTooManyRequests {
		t.Fatalf("rate-limited /caps returned %d body=%q, want 429", recA.Code, recA.Body.String())
	}

	// Client B (different IP) must NOT be bucketed with client A under "".
	recB := httptest.NewRecorder()
	reqB := httptest.NewRequest(http.MethodGet, "/caps", nil)
	reqB.RemoteAddr = "198.51.100.2:1234"
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK {
		t.Fatalf("client B affected by client A's /caps limit: got %d, want 200", recB.Code)
	}
}

// TestAuditRegressionFetcherNegMapBounded verifies Fetcher.neg enforces a hard
// cap even when all negative entries are fresh (not yet expired).
func TestAuditRegressionFetcherNegMapBounded(t *testing.T) {
	f := NewFetcher(nil, time.Second, 1<<20, 1<<20, time.Minute, 10*time.Minute)
	fe := &FetchError{MsgCode: CodeNotFound}
	for i := range 25_000 {
		f.remember(fmt.Sprintf("key-%05d", i), fe)
	}
	f.negMu.Lock()
	n := len(f.neg)
	f.negMu.Unlock()
	if n > 16384 {
		t.Fatalf("Fetcher.neg grew to %d entries (> 16384 hard cap)", n)
	}
}

type recordingCatalog struct {
	seenKinds [][]metav1.MetaKind
}

func (r *recordingCatalog) CatalogNetworks() []string { return []string{networkWeb} }
func (r *recordingCatalog) SearchCatalog(_ context.Context, _ string, req *metav1.SearchRequest, _ int) (meta.Chunk, error) {
	r.seenKinds = append(r.seenKinds, slices.Clone(req.GetKinds()))
	return meta.Chunk{}, nil
}

// TestAuditRegressionSearchCanonicalizesKinds verifies that reordered or
// duplicate req.Kinds produce identical canonical (sorted, deduplicated)
// Kinds passed to CatalogSource.SearchCatalog.
func TestAuditRegressionSearchCanonicalizesKinds(t *testing.T) {
	cat := &recordingCatalog{}
	cs := &catalogSearch{cfg: SearchConfig{Catalog: cat, MaxLimit: 50, Window: 100}}
	_, _ = cs.run(context.Background(), &metav1.SearchRequest{
		Query: "ubuntu",
		Kinds: []metav1.MetaKind{metav1.MetaKind_META_KIND_CONTAINER, metav1.MetaKind_META_KIND_WEB, metav1.MetaKind_META_KIND_ED2K},
	})
	_, _ = cs.run(context.Background(), &metav1.SearchRequest{
		Query: "ubuntu",
		Kinds: []metav1.MetaKind{metav1.MetaKind_META_KIND_ED2K, metav1.MetaKind_META_KIND_CONTAINER, metav1.MetaKind_META_KIND_WEB},
	})
	if len(cat.seenKinds) != 2 {
		t.Fatalf("seenKinds len = %d, want 2", len(cat.seenKinds))
	}
	if !slices.IsSorted(cat.seenKinds[0]) {
		t.Fatalf("Kinds passed to SearchCatalog not sorted: %v", cat.seenKinds[0])
	}
	if !slices.Equal(cat.seenKinds[0], cat.seenKinds[1]) {
		t.Fatalf("reordered Kinds produced different slices: %v vs %v", cat.seenKinds[0], cat.seenKinds[1])
	}
}
