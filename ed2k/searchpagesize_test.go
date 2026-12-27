package ed2k

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"
	"time"

	"enode/storage"
)

// emuleUnpacks is srchybrid/Packets.cpp UnPackPacket(250000): a buffer of ten times the
// packed size, doubled while that stays below the limit.
func emuleUnpacks(packed []byte) bool {
	const limit = 250000
	zr, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		return false
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		return false
	}
	size := min(len(packed)*10+300, limit)
	for {
		if len(raw) <= size {
			return true
		}
		if size *= 2; size >= limit {
			return false
		}
	}
}

func wideRows(n int, unit string, media bool, random bool) []storage.File {
	rng := rand.New(rand.NewSource(1))
	text := func(chars int) string {
		if !random {
			return strings.Repeat(unit, chars)
		}
		var b strings.Builder
		for range chars {
			b.WriteRune(rune(0x4E00 + rng.Intn(0x5000)))
		}
		return b.String()
	}
	files := make([]storage.File, n)
	for i := range files {
		h := make([]byte, 16)
		rng.Read(h)
		binary.LittleEndian.PutUint32(h, uint32(i))
		files[i] = storage.File{Hash: h, Name: text(255), Size: 5 << 32, Type: "Video", Sources: 1, SourceID: 1, SourcePort: 1}
		if media {
			files[i].Title, files[i].Artist, files[i].Album, files[i].Codec = text(128), text(128), text(128), text(32)
			files[i].Runtime, files[i].Bitrate = 1, 1
		}
	}
	return files
}

// TestSearchPagesUnpackInEMule pages through results of the widest names through a real
// session. Every page must unpack in eMule and no row may be lost or sent twice.
func TestSearchPagesUnpackInEMule(t *testing.T) {
	cases := []struct {
		name  string
		files []storage.File
		pages int // 0: more than the row count alone gives
	}{
		{"ordinary names", wideRows(600, "abc", false, false)[:600], 0},
		{"short names", func() []storage.File {
			f := wideRows(600, "a", false, false)
			for i := range f {
				f[i].Name = fmt.Sprintf("Example %d.avi", i)
			}
			return f
		}(), 3},
		{"same emoji", wideRows(400, "😀", false, false), 0},
		{"same CJK, media tags", wideRows(400, "漢", true, false), 0},
		{"random CJK, media tags", wideRows(400, "", true, true), 0},
	}
	for _, c := range cases {
		client, conn := loggedSearchClient(t, storage.NewMemoryEngine(), TCPRuntimeConfig{MoreResultsMax: 1000, MoreResultsTTL: time.Minute})
		client.noZlib = false
		client.sendSearchPage(c.files)
		seen := map[string]int{}
		pages, widest := 0, 0
		for more := true; more; {
			conn.mu.Lock()
			raw := conn.written[len(conn.written)-1]
			conn.mu.Unlock()
			payload := raw[6:]
			if raw[0] == PrZlib {
				if !emuleUnpacks(payload) {
					t.Fatalf("%s: page %d does not unpack in eMule", c.name, pages+1)
				}
				var err error
				if payload, err = InflateZlibPayload(payload); err != nil {
					t.Fatal(err)
				}
			}
			rows, err := NewBufferFromBytes(payload).GetFileList()
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				seen[string(r.Hash)]++
			}
			pages++
			widest = max(widest, len(payload))
			if more = payload[len(payload)-1] == 1; more {
				client.handleQueryMoreResult()
			}
		}
		t.Logf("input: %s, %d rows output: %d pages, widest %d bytes, %d different rows", c.name, len(c.files), pages, widest, len(seen))
		if len(seen) != len(c.files) {
			t.Errorf("%s: %d rows arrived, want %d", c.name, len(seen), len(c.files))
		}
		if widest > storage.MaxSearchPageBytes {
			t.Errorf("%s: page of %d bytes", c.name, widest)
		}
		if c.pages != 0 && pages != c.pages {
			t.Errorf("%s: %d pages, want %d", c.name, pages, c.pages)
		}
	}
}

// TestSearchRowMaxBytesIsABound compares the bound with what the encoder writes.
func TestSearchRowMaxBytesIsABound(t *testing.T) {
	full := wideRows(1, "漢", true, false)[0]
	meta := full
	meta.Meta = &storage.MetaInfo{Kind: 1, Version: 1, Network: 1, FileIndex: 1, FilePath: "a/b", TotalSize: 1 << 40,
		CatalogID: "id", Seeders: 1, Peers: 1, AgeDays: 1, Indexer: "x", Flags: 1, Magnet: "magnet:?xt=urn:btih:00"}
	for name, f := range map[string]storage.File{"plain": {Hash: make([]byte, 16), Name: "a"}, "media": full, "meta": meta} {
		pkt, err := buildSearchResultPacketRaw([]storage.File{f}, false)
		if err != nil {
			t.Fatal(err)
		}
		got := len(pkt.Bytes()) - 6 - searchResultOverhead
		bound := searchRowMaxBytes(&f)
		t.Logf("input: %s row output: %d bytes, bound %d", name, got, bound)
		if got > bound {
			t.Errorf("%s: row takes %d bytes, over the bound %d", name, got, bound)
		}
	}
}

// TestHashSearchIgnoresFilters searches by hash with filters that exclude the file.
func TestHashSearchIgnoresFilters(t *testing.T) {
	leaf := func(s string) []byte {
		return append(binary.LittleEndian.AppendUint16([]byte{0x01}, uint16(len(s))), s...)
	}
	audio := append(append(binary.LittleEndian.AppendUint16([]byte{0x02}, 5), "Audio"...), 1, 0, 3)
	join := func(op byte, l, r []byte) []byte { return append(append([]byte{0, op}, l...), r...) }
	hash := leaf("ed2k::" + wireHashHex)
	for _, c := range []struct {
		name  string
		query []byte
		want  int
	}{
		{"hash", hash, 1},
		{"hash AND type=Audio", join(0, hash, audio), 1},
		{"(hash AND other word) AND type=Audio", join(0, join(0, hash, leaf("nothing")), audio), 0},
		{"(hash AND matching word) AND type=Audio", join(0, join(0, hash, leaf("example")), audio), 0},
		{"hash AND matching word", join(0, hash, leaf("example")), 1},
		{"hash with the wrong size AND type", join(0, leaf("ed2k:5:"+wireHashHex), audio), 0},
		{"type=Audio AND hash", join(0, audio, hash), 1},
		{"hash NOT example", join(2, hash, leaf("example")), 1},
	} {
		client, conn := loggedSearchClient(t, hashSearchEngine(t), TCPRuntimeConfig{})
		client.handleSearchRequest(NewBufferFromBytes(c.query))
		conn.mu.Lock()
		raw := conn.written[len(conn.written)-1]
		conn.mu.Unlock()
		got := searchResultNames(t, raw)
		t.Logf("input: %s output: %v", c.name, got)
		if len(got) != c.want {
			t.Errorf("%s: %d results, want %d", c.name, len(got), c.want)
		}
	}
}
