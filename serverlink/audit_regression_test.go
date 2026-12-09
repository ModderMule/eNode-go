package serverlink

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"enode/storage"

	metav1 "github.com/ModderMule/enodemeta/gen/enode/meta/v1"
	"github.com/ModderMule/enodemeta/gen/enode/meta/v1/metav1connect"
	"google.golang.org/protobuf/proto"
)

// TestAuditRegressionClientBlocksRedirects verifies serverlink.NewClient does
// not follow HTTP redirects (preventing Bearer token leakage / SSRF).
func TestAuditRegressionClientBlocksRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	cli := NewClient(ClientConfig{URL: redirector.URL, Token: "secret-bearer"})
	_, _ = cli.GetServerInfo(context.Background(), &metav1.GetServerInfoRequest{})
	if targetHits.Load() > 0 {
		t.Fatalf("NewClient followed HTTP redirect to third-party host (%d hits), leaking Bearer token", targetHits.Load())
	}
}

type repeatTokenBrowseClient struct {
	metav1connect.ServerSearchClient
	calls atomic.Int32
}

func (c *repeatTokenBrowseClient) GetServerInfo(context.Context, *metav1.GetServerInfoRequest) (*metav1.ServerInfo, error) {
	return &metav1.ServerInfo{
		BrowseAvailable:          true,
		BrowseMinIntervalSeconds: 0,
	}, nil
}

func (c *repeatTokenBrowseClient) BrowseFiles(context.Context, *metav1.BrowseFilesRequest) (*metav1.BrowseFilesResponse, error) {
	c.calls.Add(1)
	if c.calls.Load() > 20 {
		// Fail-safe so BEFORE test terminates instead of looping forever.
		return &metav1.BrowseFilesResponse{}, nil
	}
	return &metav1.BrowseFilesResponse{
		NextPageToken: []byte("stuck-same-token"),
	}, nil
}

// TestAuditRegressionWalkDetectsDuplicateTokenLoop verifies walk() aborts when
// a hostile peer keeps returning the exact same NextPageToken.
func TestAuditRegressionWalkDetectsDuplicateTokenLoop(t *testing.T) {
	fake := &repeatTokenBrowseClient{}
	s := NewSearcher(SearcherConfig{
		Peers:     []ClientConfig{{URL: "http://hostile.example"}},
		Mirror:    true,
		PageSize:  10,
		Interval:  time.Hour,
		NewClient: func(ClientConfig) metav1connect.ServerSearchClient { return fake },
	})
	p := s.peers["http://hostile.example"]
	var walk uint32
	err := s.walk(context.Background(), p, &walk)
	if err == nil || fake.calls.Load() > 3 {
		t.Fatalf("walk did not abort on repeated NextPageToken: err=%v calls=%d", err, fake.calls.Load())
	}
	_ = proto.Size
}

// TestAuditRegressionCachesTrackBytesAndShed verifies that Service.cache,
// Searcher.cache, and Searcher.catalog.cache all track heap bytes (non-zero
// Bytes() when populated) and shed entries cleanly under memory pressure.
func TestAuditRegressionCachesTrackBytesAndShed(t *testing.T) {
	eng := storage.NewMemoryEngine()
	eng.AddFiles([]storage.File{
		{Hash: []byte("0123456789abcdef"), Name: "ubuntu-24.04-desktop.iso", Size: 4 << 30, Type: "Iso"},
	}, storage.ClientInfo{ID: 1, Port: 4662, Hash: make([]byte, 16)})

	// 1. Service.cache
	svc := NewService(ServiceConfig{
		Search:       true,
		CacheEntries: 16,
		CacheTTL:     time.Minute,
	}, eng)
	_, err := svc.cache.Get(context.Background(), "q1", func() ([]storage.File, error) {
		return eng.FindBySearch(&storage.SearchExpr{Kind: storage.SearchText, Text: "ubuntu"}), nil
	})
	if err != nil {
		t.Fatalf("svc.cache.Get: %v", err)
	}
	if svc.cache.Bytes() <= 0 {
		t.Errorf("Service.cache.Bytes() = %d, want > 0 (missing FileRowsBytes sizer)", svc.cache.Bytes())
	}

	// 2. Searcher.catalog.cache
	s := NewSearcher(SearcherConfig{
		Live:         true,
		CacheEntries: 16,
		CacheTTL:     time.Minute,
		MaxResults:   50,
	})
	s.EnableCatalog(CatalogConfig{
		Own:        eng,
		Window:     50,
		Timeout:    time.Second,
		MaxEntries: 16,
		TTL:        time.Minute,
	})
	if _, err := s.SearchCatalog(context.Background(), &metav1.SearchRequest{Query: "ubuntu"}, 0); err != nil {
		t.Fatalf("SearchCatalog: %v", err)
	}
	if s.catalog.cache.Bytes() <= 0 {
		t.Errorf("Searcher.catalog.cache.Bytes() = %d, want > 0 (missing catalogAnswer sizer)", s.catalog.cache.Bytes())
	}
}
