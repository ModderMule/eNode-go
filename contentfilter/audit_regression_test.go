package contentfilter

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// TestAuditRegressionUpdaterBlocksCrossHostRedirect verifies the content filter
// updater refuses cross-host redirects so X-Server-Key is never leaked.
func TestAuditRegressionUpdaterBlocksCrossHostRedirect(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(DefaultKeyHeader) != "" {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/steal", http.StatusFound)
	}))
	defer redir.Close()

	pub, _, _ := ed25519.GenerateKey(nil)
	u := NewUpdater(UpdateConfig{
		Targets:   []UpdateTarget{{Name: "hash ban list", URL: redir.URL + "/list.txt", Path: filepath.Join(t.TempDir(), "list.txt")}},
		PublicKey: pub,
		AccessKey: 0xdeadbeef,
	}, nil)
	res := u.UpdateAll(context.Background())
	if leaked.Load() {
		t.Fatal("Updater leaked X-Server-Key across cross-host redirect")
	}
	if len(res) != 1 || res[0].Err == nil {
		t.Fatalf("expected error on cross-host redirect, got %+v", res)
	}
	_ = time.Second
}

// TestAuditRegressionHashListCompactSorted verifies HashList stores sorted
// pointer-free [16]byte hashes with a 256-bucket index rather than a Go map.
func TestAuditRegressionHashListCompactSorted(t *testing.T) {
	var buf bytes.Buffer
	const n = 20_000
	var sample [][HashSize]byte
	for i := range n {
		var h [HashSize]byte
		h[0] = byte(i & 0xff)
		h[1] = byte((i >> 8) & 0xff)
		h[2] = byte((i >> 16) & 0xff)
		h[15] = byte(i*31 + 7)
		buf.WriteString(hex.EncodeToString(h[:]))
		buf.WriteByte('\n')
		if i%1000 == 0 || i == n-1 {
			sample = append(sample, h)
		}
	}
	// Duplicate entry to confirm deduplication.
	buf.WriteString(hex.EncodeToString(sample[0][:]))
	buf.WriteByte('\n')

	list, err := ParseHashList(&buf)
	if err != nil {
		t.Fatalf("ParseHashList: %v", err)
	}
	if list.Len() != n {
		t.Fatalf("Len() = %d, want %d", list.Len(), n)
	}
	if list.Parsed != n+1 {
		t.Fatalf("Parsed = %d, want %d", list.Parsed, n+1)
	}
	for _, h := range sample {
		if !list.Contains(h[:]) {
			t.Fatalf("Contains(%x) = false, want true", h)
		}
	}
	var absent [HashSize]byte
	absent[0], absent[14] = 0x7f, 0xee
	if list.Contains(absent[:]) {
		t.Fatalf("Contains(absent) = true, want false")
	}

	rv := reflect.ValueOf(*list)
	for i := range rv.NumField() {
		if rv.Field(i).Kind() == reflect.Map {
			t.Fatalf("HashList still stores a Go map field %q instead of sorted [][16]byte", rv.Type().Field(i).Name)
		}
	}
}
