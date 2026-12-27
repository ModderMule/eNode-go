package storage

import (
	"encoding/binary"
	"testing"
	"time"
)

// checkSourceOrder offers one file from 300 clients, the older 40 of them HighID and one
// with a verified IPv6, and expects every lookup to return those 41 first, each group
// newest first, then the newest LowIDs up to the wire limit. pause runs between groups,
// so that an engine storing whole seconds can tell their age apart.
func checkSourceOrder(t *testing.T, engine Engine, pause time.Duration) {
	t.Helper()
	const total, high = 300, 40
	hash, other := []byte("source-order-001"), []byte("source-order-002")
	for i := range total {
		info := ClientInfo{ID: uint32(1000 + i), Port: 4662, Hash: make([]byte, 16)}
		copy(info.Hash, "order-client")
		binary.BigEndian.PutUint32(info.Hash[12:], uint32(i))
		if i < high {
			info.ID = 0x0A000000 + uint32((i*37)%high) // not in offer order
		}
		if i == high {
			info.IPv6, info.IPv6Reachable = append([]byte{0x20, 0x01}, make([]byte, 14)...), true
		}
		id, err := engine.Connect(info)
		if err != nil {
			t.Fatal(err)
		}
		info.StoreID = id
		files := []File{{Hash: hash, Name: "order.avi", Size: 10}}
		if i == 0 {
			files = append(files, File{Hash: other, Name: "other.avi", Size: 11})
		}
		engine.AddFiles(files, info)
		if i == high/2-1 || i == high-1 || i == total/2 {
			time.Sleep(pause)
		}
	}
	key := SourceLookupKey{Hash: [16]byte(hash), Size: 10}
	otherKey := SourceLookupKey{Hash: [16]byte(other), Size: 11}
	batch := GetSourcesBatch(engine, []SourceLookupKey{key, otherKey})
	byHashes := GetSourcesByHashes(engine, [][]byte{hash, other})
	if len(batch[otherKey]) != 1 || len(byHashes[otherKey.Hash]) != 1 {
		t.Errorf("second file: %d and %d sources, want 1", len(batch[otherKey]), len(byHashes[otherKey.Hash]))
	}
	for name, got := range map[string][]Source{
		"GetSources": engine.GetSources(hash, 10), "GetSourcesByHash": engine.GetSourcesByHash(hash),
		"GetSourcesBatch": batch[key], "GetSourcesByHashes": byHashes[key.Hash],
	} {
		if len(got) != MaxWireSources {
			t.Errorf("%s: %d sources, want %d", name, len(got), MaxWireSources)
			continue
		}
		index := func(s Source) int { return int(binary.BigEndian.Uint32(s.UserHash[12:])) }
		direct := 0
		for direct < len(got) && (got[direct].ID > maxLowID || got[direct].IPv6Reachable) {
			direct++
		}
		oldLow := 0
		for _, s := range got[direct:] {
			if s.ID > maxLowID || s.IPv6Reachable {
				t.Errorf("%s: a direct source after a LowID one", name)
			}
			if index(s) <= total/2 {
				oldLow++
			}
		}
		// 149 LowIDs are newer than the middle pause; the other 65 come from before it.
		firstHalf := index(got[0]) == high && index(got[1]) >= high/2 && index(got[high]) < high/2
		t.Logf("input: %d sources, %d direct; %s output: %d, direct first=%d, first=#%d last direct=#%d, older LowIDs=%d",
			total, high+1, name, len(got), direct, index(got[0]), index(got[max(direct-1, 0)]), oldLow)
		if direct != high+1 || !firstHalf || oldLow != MaxWireSources-direct-(total-total/2-1) {
			t.Errorf("%s: wrong order", name)
		}
	}
}

func TestMemorySourceOrder(t *testing.T) { checkSourceOrder(t, NewMemoryEngine(), 0) }

func TestMySQLSourceOrder(t *testing.T) {
	requireIntegration(t)
	engine, _ := startMySQL(t, "enode_source_order")
	checkSourceOrder(t, engine, 1100*time.Millisecond)
}

func TestMariaDBSourceOrder(t *testing.T) {
	requireIntegration(t)
	checkSourceOrder(t, startMariaDB(t, "enode_source_order"), 1100*time.Millisecond)
}

func TestMongoSourceOrder(t *testing.T) {
	requireIntegration(t)
	checkSourceOrder(t, startMongoEngine(t, "enode_source_order"), 5*time.Millisecond)
}
