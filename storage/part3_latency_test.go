package storage

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPart3DefaultManticoreConnections(t *testing.T) {
	cfg := (ManticoreConfig{}).withDefaults()
	t.Logf("input: zero ManticoreConfig; output: DefaultManticoreConnections=%d cfg.Connections=%d",
		DefaultManticoreConnections, cfg.Connections)
	if DefaultManticoreConnections != 8 || cfg.Connections != 8 {
		t.Fatalf("got DefaultManticoreConnections=%d cfg.Connections=%d, want 8", DefaultManticoreConnections, cfg.Connections)
	}
}

func TestPart3MemoryGetSourcesBatchAndByHashes(t *testing.T) {
	eng := NewMemoryEngine()
	c1 := ClientInfo{Hash: make([]byte, 16), ID: 0x01020304, Port: 4662}
	c1.Hash[0] = 1
	c2 := ClientInfo{Hash: make([]byte, 16), ID: 0x05060708, Port: 4663}
	c2.Hash[0] = 2
	c3 := ClientInfo{Hash: make([]byte, 16), ID: 0x090a0b0c, Port: 4664}
	c3.Hash[0] = 3
	for _, c := range []ClientInfo{c1, c2, c3} {
		if _, err := eng.Connect(c); err != nil {
			t.Fatal(err)
		}
	}

	h1 := [16]byte{0x11}
	h2 := [16]byte{0x22}
	h3 := [16]byte{0x33} // absent
	eng.AddFiles([]File{
		{Hash: h1[:], Name: "alpha.bin", Size: 1000},
		{Hash: h2[:], Name: "beta.bin", Size: 2000},
	}, c1)
	eng.AddFiles([]File{
		{Hash: h1[:], Name: "alpha.bin", Size: 1000},
	}, c2)
	eng.AddFiles([]File{
		{Hash: h1[:], Name: "alpha-alt.bin", Size: 1500},
	}, c3)

	keys := []SourceLookupKey{
		{Hash: h1, Size: 1000},
		{Hash: h1, Size: 1500},
		{Hash: h2, Size: 2000},
		{Hash: h3, Size: 9999},
	}
	batch := GetSourcesBatch(eng, keys)
	t.Logf("input: %d lookup keys; output: h1@1000=%d h1@1500=%d h2@2000=%d h3=%d",
		len(keys), len(batch[keys[0]]), len(batch[keys[1]]), len(batch[keys[2]]), len(batch[keys[3]]))
	if len(batch[keys[0]]) != 2 || len(batch[keys[1]]) != 1 || len(batch[keys[2]]) != 1 || len(batch[keys[3]]) != 0 {
		t.Fatalf("unexpected GetSourcesBatch counts: %+v", batch)
	}

	byHash := GetSourcesByHashes(eng, [][]byte{h1[:], h2[:], h3[:], h1[:]})
	t.Logf("input: 4 hashes (with duplicate + absent); output: h1=%d h2=%d h3=%d",
		len(byHash[h1]), len(byHash[h2]), len(byHash[h3]))
	if len(byHash[h1]) != 3 || len(byHash[h2]) != 1 || len(byHash[h3]) != 0 {
		t.Fatalf("unexpected GetSourcesByHashes counts: h1=%d h2=%d h3=%d", len(byHash[h1]), len(byHash[h2]), len(byHash[h3]))
	}
}

func TestPart3Ed3kBatchStoreMemory(t *testing.T) {
	ctx := context.Background()
	eng := NewMemoryEngine()
	now := time.Now().UTC().Truncate(time.Second)

	target := [16]byte{0xaa}
	var kwItems []Ed3kKeywordBatchItem
	for i := range 10 {
		var root [32]byte
		root[0] = byte(i + 1)
		kwItems = append(kwItems, Ed3kKeywordBatchItem{
			Record: Ed3kKeyword{
				Target:      target,
				Root:        root,
				PubKey:      [32]byte{0x01},
				PublisherID: [16]byte{0x01},
				Signed:      []byte{byte(i + 1), 0x99},
				Words:       []string{"ubuntu", "iso"},
				Ext:         "iso",
				Size:        1024 * uint64(i+1),
				Host:        "198.51.100.1",
				Site:        "198.51.100.0/24",
				Expires:     now.Add(24 * time.Hour),
			},
		})
	}
	kwRes, err := StoreEd3kKeywordsBatch(ctx, eng, kwItems, DefaultEd3kLimits, now)
	t.Logf("input: %d keyword items; output: results=%v err=%v", len(kwItems), kwRes, err)
	if err != nil || len(kwRes) != len(kwItems) {
		t.Fatalf("StoreEd3kKeywordsBatch failed: len=%d err=%v", len(kwRes), err)
	}
	for i, r := range kwRes {
		if r != Ed3kStored {
			t.Fatalf("item %d result=%v, want STORED", i, r)
		}
	}

	var srcRecs []Ed3kSource
	var conns []string
	for i := range 5 {
		var tgt [16]byte
		tgt[0] = byte(i + 1)
		conn := "node-" + string(rune('a'+i))
		conns = append(conns, conn)
		srcRecs = append(srcRecs, Ed3kSource{
			Target:      tgt,
			NodeID:      [16]byte{byte(i + 10)},
			Peer:        []byte{byte(i + 1)},
			Host:        "198.51.100.2",
			Site:        "198.51.100.0/24",
			EP4:         netip.MustParseAddrPort("198.51.100.2:4662"),
			ED2K:        true,
			LifetimeEnd: now.Add(time.Hour),
			KeptBy:      conn,
		})
	}
	srcRes, err := StoreEd3kSourcesBatch(ctx, eng, srcRecs, DefaultEd3kLimits, now)
	t.Logf("input: %d source records; output: results=%v err=%v", len(srcRecs), srcRes, err)
	if err != nil || len(srcRes) != len(srcRecs) {
		t.Fatalf("StoreEd3kSourcesBatch failed: len=%d err=%v", len(srcRes), err)
	}
	if err := KeepEd3kSourcesBatch(ctx, eng, conns, now.Add(3*time.Hour)); err != nil {
		t.Fatalf("KeepEd3kSourcesBatch failed: %v", err)
	}
	// After original 1h lifetime, kept sources must still be alive at now+2h.
	got, _, err := eng.SearchEd3kSources(ctx, srcRecs[0].Target, 0, 10, now.Add(2*time.Hour))
	t.Logf("input: SearchEd3kSources at now+2h after KeepEd3kSourcesBatch(+3h); output: count=%d err=%v", len(got), err)
	if err != nil || len(got) != 1 {
		t.Fatalf("kept source did not survive past initial lifetime: len=%d err=%v", len(got), err)
	}
}

func TestPart3ManticoreMergeFileListsAndMongoSeqBlock(t *testing.T) {
	h1 := [16]byte{1}
	h2 := [16]byte{2}
	merged := mergeFileLists([][]File{
		{{Hash: h1[:], Size: 100, Sources: 2}, {Hash: h2[:], Size: 200, Sources: 1}},
		{{Hash: h1[:], Size: 100, Sources: 5}, {Hash: h1[:], Size: 300, Sources: 3}},
	}, MaxSearchResults)
	t.Logf("input: two overlapping file lists + accountSeqBlockSize=%d; output: merged=%d files", accountSeqBlockSize, len(merged))
	if len(merged) != 3 {
		t.Fatalf("got %d merged files, want 3 (h1@100 deduped, h1@300 kept, h2@200 kept)", len(merged))
	}
	if accountSeqBlockSize != 64 {
		t.Fatalf("accountSeqBlockSize=%d, want 64", accountSeqBlockSize)
	}
}
