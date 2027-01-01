package index

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"enode/ed3k/ed3kpb"
	"enode/ed3k/ident"
	"enode/ed3k/sig"
	"enode/ed3k/token"
	"enode/storage"
)

var now = time.Unix(1_800_000_000, 0)

type pub struct {
	priv ed25519.PrivateKey
	peer Peer
}

func newPub(t *testing.T, addr string) pub {
	t.Helper()
	pk, priv, _ := ed25519.GenerateKey(rand.Reader)
	return pub{priv: priv, peer: Peer{ID: ident.NodeIDOf(pk), Key: pk, Remote: netip.MustParseAddrPort(addr), ED2K: true, Open: true}}
}

func newIndex() *Index {
	return New(Config{Store: storage.NewMemoryEngine(), Now: func() time.Time { return now }})
}

func keywordRecord(t *testing.T, p pub, name string, root []byte, word string, expires time.Time) (*ed3kpb.KadRequest, [16]byte) {
	t.Helper()
	target := token.KeywordTarget(0, word)
	body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(expires.Unix()),
		File: &ed3kpb.FileInfo{Root: root, Size: 1000, Name: name, Ed2K: make([]byte, 16)}})
	s := sig.Sign(p.priv, ed3kpb.Kind_KEYWORD, target[:], body)
	return &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD, Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{s}}}, target
}

func handle(t *testing.T, x *Index, req *ed3kpb.KadRequest, p Peer) (*ed3kpb.KadAnswer, *ed3kpb.Error) {
	t.Helper()
	ans, e, err := x.Handle(context.Background(), req, p)
	if err != nil {
		t.Fatalf("internal error: %v", err)
	}
	return ans, e
}

func TestLayoutAndKinds(t *testing.T) {
	x := newIndex()
	p := newPub(t, "81.2.3.4:4662").peer
	tgt := make([]byte, 16)
	cases := []struct {
		name        string
		req         *ed3kpb.KadRequest
		err         ed3kpb.Error_Code
		responsible bool
	}{
		{"short target", &ed3kpb.KadRequest{Target: []byte{1}, Kind: ed3kpb.Kind_SOURCE, Search: &ed3kpb.Query{}}, ed3kpb.Error_MALFORMED, false},
		{"search and store", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_SOURCE, Search: &ed3kpb.Query{}, Store: &ed3kpb.Store{}}, ed3kpb.Error_MALFORMED, false},
		{"neither", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_KEYWORD}, -1, true},
		{"kind HEAD", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_HEAD, Search: &ed3kpb.Query{}}, -1, false},
		{"level 16", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_KEYWORD, Level: 16, Search: &ed3kpb.Query{}}, -1, false},
		{"65 terms", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_KEYWORD, Search: &ed3kpb.Query{All: make([]string, 65)}}, ed3kpb.Error_MALFORMED, false},
		{"also not n×16", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_SOURCE, Store: &ed3kpb.Store{Source: &ed3kpb.Peer{}, Also: make([]byte, 5)}}, ed3kpb.Error_MALFORMED, false},
		{"signer of 31 bytes", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_KEYWORD, Store: &ed3kpb.Store{Signer: make([]byte, 31)}}, ed3kpb.Error_MALFORMED, false},
		{"store without a record of the kind", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_KEYWORD, Store: &ed3kpb.Store{Note: &ed3kpb.Signed{}}}, ed3kpb.Error_MALFORMED, false},
		// signer is MALFORMED only for a kind that uses it (§10.7).
		{"unknown kind 99, signer of 64 bytes", &ed3kpb.KadRequest{Target: tgt, Kind: 99, Store: &ed3kpb.Store{Signer: make([]byte, 64)}}, -1, false},
		{"kind NONE, signer of 64 bytes", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_NONE, Store: &ed3kpb.Store{Signer: make([]byte, 64)}}, -1, false},
		{"kind HEAD, signer of 64 bytes", &ed3kpb.KadRequest{Target: tgt, Kind: ed3kpb.Kind_HEAD, Store: &ed3kpb.Store{Signer: make([]byte, 64)}}, ed3kpb.Error_MALFORMED, false},
	}
	for _, c := range cases {
		ans, e := handle(t, x, c.req, p)
		t.Logf("%s -> answer=%v error=%v", c.name, ans, e)
		if c.err >= 0 {
			if e == nil || e.Code != c.err {
				t.Errorf("%s: want error %v", c.name, c.err)
			}
			continue
		}
		if e != nil || ans.Responsible != c.responsible {
			t.Errorf("%s: responsible=%v err=%v", c.name, ans.GetResponsible(), e)
		}
	}
}

func TestKeywordStoreAndSearch(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	root := make([]byte, 32)
	rand.Read(root)
	req, target := keywordRecord(t, a, "The.Big_Sleep (1946) [1080p].mkv", root, "sleep", now.Add(time.Hour))
	ans, e := handle(t, x, req, a.peer)
	t.Logf("store: results=%v err=%v", ans.GetResults(), e)
	if e != nil || len(ans.Results) != 0 {
		t.Fatal("valid record not stored")
	}
	ans, _ = handle(t, x, req, a.peer)
	t.Logf("again, byte for byte: %v", ans.Results)
	if len(ans.Results) != 1 || ans.Results[0] != ed3kpb.StoreResult_OLDER {
		t.Fatal("byte-identical record not OLDER")
	}
	search := func(q *ed3kpb.Query) *ed3kpb.KadAnswer {
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD, Search: q}, a.peer)
		if e != nil {
			t.Fatal(e)
		}
		return ans
	}
	found := search(&ed3kpb.Query{All: []string{"big"}, Ext: "mkv"})
	t.Logf("search big ext=mkv: files=%d keys=%d load=%d", len(found.Files), len(found.Keys), found.Load)
	if len(found.Files) != 1 || len(found.Keys) != 1 || found.Files[0].Key != 0 {
		t.Fatal("record not found")
	}
	if err := sig.CheckSigned(found.Files[0], ed3kpb.Kind_KEYWORD, target[:], found.Keys[0]); err != nil {
		t.Fatalf("answered record does not verify: %v", err)
	}
	if n := len(search(&ed3kpb.Query{All: []string{"big"}, None: []string{"1946"}}).Files); n != 0 {
		t.Fatalf("none=1946 matched %d", n)
	}
	if n := len(search(&ed3kpb.Query{All: []string{"big"}, Exts: []string{"avi", "mkv"}}).Files); n != 1 {
		t.Fatalf("exts avi,mkv matched %d", n)
	}
	if n := len(search(&ed3kpb.Query{All: []string{"big"}, Exts: []string{"mp3"}}).Files); n != 0 {
		t.Fatalf("exts mp3 matched %d", n)
	}
	if n := len(search(&ed3kpb.Query{All: []string{"big"}, MinDuration: 1}).Files); n != 0 {
		t.Fatalf("min_duration 1 matched a record without duration: %d", n)
	}

	// Records that fail a check.
	b := newPub(t, "81.2.4.5:4662")
	wrongWord, _ := keywordRecord(t, b, "Another Film.mkv", root, "sleep", now.Add(time.Hour))
	expired, _ := keywordRecord(t, b, "Sleep.mkv", root, "sleep", now.Add(-time.Minute))
	tooFar, _ := keywordRecord(t, b, "Sleep.mkv", root, "sleep", now.Add(SignedLifetime+2*time.Hour))
	forged, _ := keywordRecord(t, b, "Sleep.mkv", root, "sleep", now.Add(time.Hour))
	forged.Store.Files[0].Sigs[0].Sig[0] ^= 1
	extOnly, _ := keywordRecord(t, b, "film.sleep", root, "sleep", now.Add(time.Hour))
	for name, r := range map[string]*ed3kpb.KadRequest{"no such keyword": wrongWord, "expired": expired,
		"beyond lifetime": tooFar, "forged": forged, "extension word": extOnly} {
		ans, _ := handle(t, x, r, b.peer)
		t.Logf("%s -> %v", name, ans.Results)
		if len(ans.Results) != 1 || ans.Results[0] != ed3kpb.StoreResult_REJECTED {
			t.Errorf("%s: %v", name, ans.Results)
		}
	}
}

// TestRecordLifetime: 7 days are accepted by default, and RecordLifetime lowers it.
func TestRecordLifetime(t *testing.T) {
	root := make([]byte, 32)
	rand.Read(root)
	for _, c := range []struct {
		name          string
		limit, expiry time.Duration
		ok            bool
	}{
		{"default, 7 days", 0, 7 * 24 * time.Hour, true},
		{"default, 7 days + 2 h", 0, 7*24*time.Hour + 2*time.Hour, false},
		{"limit 24 h, 24 h", 24 * time.Hour, 24 * time.Hour, true},
		{"limit 24 h, 7 days", 24 * time.Hour, 7 * 24 * time.Hour, false},
	} {
		x := New(Config{Store: storage.NewMemoryEngine(), Now: func() time.Time { return now }, RecordLifetime: c.limit})
		a := newPub(t, "81.2.3.4:4662")
		kw, target := keywordRecord(t, a, "Sleep.mkv", root, "sleep", now.Add(c.expiry))
		body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(c.expiry).Unix()), Note: &ed3kpb.Note{Rating: 4, Text: "good"}})
		note := &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_NOTE,
			Store: &ed3kpb.Store{Note: sig.Sign(a.priv, ed3kpb.Kind_NOTE, target[:], body)}}
		for _, req := range []*ed3kpb.KadRequest{kw, note} {
			ans, e := handle(t, x, req, a.peer)
			t.Logf("input: %s, %v output: results=%v err=%v", c.name, req.Kind, ans.GetResults(), e)
			if e != nil || (len(ans.Results) == 0) != c.ok {
				t.Errorf("%s, %v: results=%v err=%v", c.name, req.Kind, ans.GetResults(), e)
			}
		}
	}
}

func TestSourceBinding(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	target := make([]byte, 16)
	rand.Read(target)
	also := make([]byte, 32)
	rand.Read(also)
	claimed := ident.EncodeEndpoint(netip.MustParseAddrPort("9.9.9.9:1"))
	req := &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE,
		Store: &ed3kpb.Store{Source: &ed3kpb.Peer{Ep4: claimed}, Also: also}}
	ans, _ := handle(t, x, req, a.peer)
	t.Logf("store with 2 also targets: %v", ans.Results)
	if len(ans.Results) != 0 {
		t.Fatal("source not stored under all targets")
	}
	for _, tg := range [][]byte{target, also[:16], also[16:]} {
		ans, _ := handle(t, x, &ed3kpb.KadRequest{Target: tg, Kind: ed3kpb.Kind_SOURCE, Search: &ed3kpb.Query{}}, a.peer)
		if len(ans.Sources) != 1 {
			t.Fatalf("target %x: %d sources", tg, len(ans.Sources))
		}
		ep, _, _ := ident.DecodeEndpoint(ans.Sources[0].Ep4)
		t.Logf("target %x: id=%x ep4=%v", tg, ans.Sources[0].Id, ep)
		if ep != a.peer.Remote || ident.NodeID(ans.Sources[0].Id) != a.peer.ID {
			t.Fatal("source not bound to the connection")
		}
	}
	named := proto.Clone(req).(*ed3kpb.KadRequest)
	named.Store.Source.Id = make([]byte, 16)
	named.Store.Also = nil
	ans, _ = handle(t, x, named, a.peer)
	if ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatal("source with an id accepted")
	}
	private := newPub(t, "192.168.1.5:4662")
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE, Store: &ed3kpb.Store{Source: &ed3kpb.Peer{}}}, private.peer)
	t.Logf("source from a private address on the public network: %v", ans.Results)
	if ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatal("private source accepted")
	}
}

func TestNotes(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	target := make([]byte, 16)
	rand.Read(target)
	body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(time.Hour).Unix()), Note: &ed3kpb.Note{Rating: 4, Text: "good"}})
	s := sig.Sign(a.priv, ed3kpb.Kind_NOTE, target, body)
	ans, _ := handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_NOTE, Store: &ed3kpb.Store{Note: s}}, a.peer)
	if len(ans.Results) != 0 {
		t.Fatalf("note: %v", ans.Results)
	}
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_NOTE, Search: &ed3kpb.Query{}}, a.peer)
	t.Logf("notes: %d keys: %d", len(ans.Notes), len(ans.Keys))
	if len(ans.Notes) != 1 || len(ans.Keys) != 1 {
		t.Fatal("note not found")
	}
	bad, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(time.Hour).Unix()), Note: &ed3kpb.Note{Rating: 6}})
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_NOTE, Store: &ed3kpb.Store{Note: sig.Sign(a.priv, ed3kpb.Kind_NOTE, target, bad)}}, a.peer)
	if ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatal("rating 6 accepted")
	}
}

func TestRateAndRecordLimit(t *testing.T) {
	x := New(Config{Store: storage.NewMemoryEngine(), Now: func() time.Time { return now }, RequestsPerMinute: 2})
	a := newPub(t, "81.2.3.4:4662")
	target := make([]byte, 16)
	q := &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE, Search: &ed3kpb.Query{}}
	var last *ed3kpb.Error
	for range 3 {
		_, last = handle(t, x, q, a.peer)
	}
	t.Logf("third search of the minute (limit 2): %v", last)
	if last == nil || last.Code != ed3kpb.Error_BUSY || last.RetryAfter == 0 {
		t.Fatal("search beyond the rate not BUSY")
	}
	st := &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE, Store: &ed3kpb.Store{Source: &ed3kpb.Peer{}}}
	for range 2 {
		handle(t, x, st, a.peer)
	}
	ans, _ := handle(t, x, st, a.peer)
	t.Logf("third store of the minute: %v", ans.Results)
	if ans.Results[0] != ed3kpb.StoreResult_BUSY {
		t.Fatal("store beyond the rate not BUSY")
	}

	y := newIndex()
	files := make([]*ed3kpb.Signed, 257)
	for i := range files {
		files[i] = &ed3kpb.Signed{Body: []byte{0xff}}
	}
	ans, _ = handle(t, y, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_KEYWORD, Store: &ed3kpb.Store{Files: files}}, a.peer)
	t.Logf("257 records: %d results, last %v", len(ans.Results), ans.Results[256])
	if len(ans.Results) != 257 || ans.Results[256] != ed3kpb.StoreResult_REJECTED {
		t.Fatal("record 257")
	}
}

// Bug 7: a KEYWORD record stored with level above 15 is REJECTED, never
// truncated to a byte; levels 1 to 15 are stored like level 0 (§10.8).
func TestStoreLevel(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	root := make([]byte, 32)
	for _, level := range []uint32{16, 256, 1} {
		rand.Read(root)
		target := token.KeywordTarget(uint8(level), "sleep")
		body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(time.Hour).Unix()),
			File: &ed3kpb.FileInfo{Root: root, Size: 1000, Name: "The Big Sleep.mkv"}})
		req := &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD, Level: level,
			Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], body)}}}
		ans, e := handle(t, x, req, a.peer)
		t.Logf("level %d -> results=%v error=%v", level, ans.GetResults(), e)
		stored := e == nil && len(ans.Results) == 0
		if stored != (level <= MaxLevel) {
			t.Errorf("level %d: stored=%v", level, stored)
		}
	}
}

// Bugs 8 and 9: load and spill in every answer of a responsible node: store
// answers, contacts-only answers, and SOURCE and NOTE searches (§10.8).
func TestLoadAndSpill(t *testing.T) {
	x := New(Config{Store: storage.NewMemoryEngine(), Now: func() time.Time { return now },
		Limits: storage.Ed3kLimits{SourcesPerTarget: 1, KeywordFiles: 4}})
	a := newPub(t, "81.2.3.4:4662")
	b := newPub(t, "82.2.3.4:4662")
	target := make([]byte, 16)
	rand.Read(target)
	src := &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE, Store: &ed3kpb.Store{Source: &ed3kpb.Peer{}}}
	ans, _ := handle(t, x, src, a.peer)
	t.Logf("source 1: results=%v spill=%v", ans.Results, ans.Spill)
	if len(ans.Results) != 0 || ans.Spill {
		t.Fatal("first source")
	}
	ans, _ = handle(t, x, src, b.peer)
	t.Logf("source 2 at a full target: results=%v spill=%v", ans.Results, ans.Spill)
	if ans.Results[0] != ed3kpb.StoreResult_FULL || !ans.Spill {
		t.Fatal("FULL store answer without spill")
	}
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE, Search: &ed3kpb.Query{}}, a.peer)
	t.Logf("source search: %d sources, spill=%v", len(ans.Sources), ans.Spill)
	if !ans.Spill {
		t.Fatal("SOURCE search without spill")
	}
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: ed3kpb.Kind_SOURCE}, a.peer)
	t.Logf("contacts-only SOURCE: responsible=%v spill=%v", ans.Responsible, ans.Spill)
	if !ans.Responsible || !ans.Spill {
		t.Fatal("contacts-only answer without spill")
	}

	req, kw := keywordRecord(t, a, "The Big Sleep.mkv", make([]byte, 32), "sleep", now.Add(time.Hour))
	ans, _ = handle(t, x, req, a.peer)
	t.Logf("keyword store (1 file of 4): results=%v load=%d", ans.Results, ans.Load)
	if ans.Load != 25 {
		t.Fatalf("keyword store answer load %d, want 25", ans.Load)
	}
	ans, _ = handle(t, x, &ed3kpb.KadRequest{Target: kw[:], Kind: ed3kpb.Kind_KEYWORD}, a.peer)
	t.Logf("contacts-only KEYWORD: responsible=%v load=%d", ans.Responsible, ans.Load)
	if !ans.Responsible || ans.Load != 25 {
		t.Fatal("contacts-only KEYWORD answer without load")
	}
}

// Bug 10: StrictRecordFields refuses a KEYWORD record that also carries a field
// of an extension; by default such a record is stored.
func TestStrictRecordFields(t *testing.T) {
	a := newPub(t, "81.2.3.4:4662")
	target := token.KeywordTarget(0, "sleep")
	root := make([]byte, 32)
	rand.Read(root)
	body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(time.Hour).Unix()),
		File:  &ed3kpb.FileInfo{Root: root, Size: 1000, Name: "The Big Sleep.mkv"},
		Alias: &ed3kpb.Alias{}})
	req := &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
		Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], body)}}}
	for _, strict := range []bool{false, true} {
		x := New(Config{Store: storage.NewMemoryEngine(), Now: func() time.Time { return now }, StrictRecordFields: strict})
		ans, _ := handle(t, x, req, a.peer)
		t.Logf("file + alias, strict=%v -> results=%v", strict, ans.Results)
		rejected := len(ans.Results) == 1 && ans.Results[0] == ed3kpb.StoreResult_REJECTED
		if rejected != strict {
			t.Errorf("strict=%v: rejected=%v", strict, rejected)
		}
	}
}

// TestAudioLangs is FileInfo.audio_langs against Query.audio_langs (§10.3) and
// the size limits of both.
func TestAudioLangs(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	target := token.KeywordTarget(0, "movie")
	store := func(langs string) *ed3kpb.KadAnswer {
		root := make([]byte, 32)
		_, _ = rand.Read(root)
		body, _ := proto.Marshal(&ed3kpb.Record{
			Expires: uint64(now.Add(time.Hour).Unix()),
			File:    &ed3kpb.FileInfo{Root: root, Size: 1000, Name: "movie.mkv", AudioLangs: langs},
		})
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
			Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], body)}}}, a.peer)
		if e != nil {
			t.Fatalf("store %q: %v", langs, e)
		}
		return ans
	}
	for _, l := range []string{"fr,pt-BR", "de", "", strings.Repeat("x", 64)} {
		if ans := store(l); len(ans.Results) != 0 {
			t.Fatalf("store %q: %v", l, ans.Results)
		}
	}
	ans := store(strings.Repeat("x", 65))
	t.Logf("65 B of languages -> %v", ans.Results)
	if len(ans.Results) != 1 || ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatalf("over 64 B: %v", ans.Results)
	}
	for _, c := range []struct {
		asked string
		want  int
	}{{"", 4}, {"PT", 1}, {"pt-br", 1}, {"pt-PT", 0}, {"it, DE,fr", 2}, {"é", 0}, {strings.Repeat("y", 128), 0}} {
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
			Search: &ed3kpb.Query{AudioLangs: c.asked}}, a.peer)
		t.Logf("asked %.20q -> %d files", c.asked, len(ans.GetFiles()))
		if e != nil || len(ans.Files) != c.want {
			t.Errorf("asked %q: got %d (%v), want %d", c.asked, len(ans.GetFiles()), e, c.want)
		}
	}
	_, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
		Search: &ed3kpb.Query{AudioLangs: strings.Repeat("y", 129)}}, a.peer)
	t.Logf("asked 129 B -> %v", e)
	if e == nil || e.Code != ed3kpb.Error_MALFORMED {
		t.Fatalf("over 128 B: %v", e)
	}
}

// TestSubLangs is FileInfo.sub_langs against Query.sub_langs (§10.3), apart from
// the audio languages, and the size limit of the query.
func TestSubLangs(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	target := token.KeywordTarget(0, "movie")
	for _, f := range []*ed3kpb.FileInfo{{AudioLangs: "en", SubLangs: "de,pt-BR"}, {AudioLangs: "de"}} {
		f.Root, f.Size, f.Name = make([]byte, 32), 1000, "movie.mkv"
		_, _ = rand.Read(f.Root)
		body, _ := proto.Marshal(&ed3kpb.Record{Expires: uint64(now.Add(time.Hour).Unix()), File: f})
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
			Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], body)}}}, a.peer)
		if e != nil || len(ans.Results) != 0 {
			t.Fatalf("store: %v %v", ans.GetResults(), e)
		}
	}
	for _, c := range []struct {
		audio, subs string
		want        int
	}{{"", "", 2}, {"", "DE", 1}, {"", "pt", 1}, {"", "en", 0}, {"en", "de", 1}, {"de", "de", 0}} {
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
			Search: &ed3kpb.Query{AudioLangs: c.audio, SubLangs: c.subs}}, a.peer)
		t.Logf("audio %q, subtitles %q -> %d files", c.audio, c.subs, len(ans.GetFiles()))
		if e != nil || len(ans.Files) != c.want {
			t.Errorf("audio %q, subtitles %q: got %d (%v), want %d", c.audio, c.subs, len(ans.GetFiles()), e, c.want)
		}
	}
	for n, want := range map[int]bool{128: true, 129: false} {
		_, e := handle(t, x, &ed3kpb.KadRequest{Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
			Search: &ed3kpb.Query{SubLangs: strings.Repeat("y", n)}}, a.peer)
		t.Logf("asked %d B -> %v", n, e)
		if (e == nil) != want || (e != nil && e.Code != ed3kpb.Error_MALFORMED) {
			t.Errorf("%d B of subtitle languages: %v", n, e)
		}
	}
}

// TestRecordSizeLimits is the Size row of §10.7: at the limit a record is
// stored, a byte over it REJECTED.
func TestRecordSizeLimits(t *testing.T) {
	x := newIndex()
	a := newPub(t, "81.2.3.4:4662")
	kw := token.KeywordTarget(0, "movie")
	put := func(kind ed3kpb.Kind, rec *ed3kpb.Record, unknown int) bool {
		target := kw[:]
		if kind == ed3kpb.Kind_NOTE {
			target = make([]byte, 16)
			_, _ = rand.Read(target)
		} else {
			rec.File.Root = make([]byte, 32)
			_, _ = rand.Read(rec.File.Root)
			rec.File.Size, rec.File.Name = 1000, "movie.mkv"
		}
		rec.Expires = uint64(now.Add(time.Hour).Unix())
		body, _ := proto.Marshal(rec)
		s := sig.Sign(a.priv, kind, target, body)
		if unknown > 0 { // field 100, bytes: 2 + 2 bytes of header
			s.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 100, protowire.BytesType), make([]byte, unknown)))
		}
		s.Key = 300 // not counted
		st := &ed3kpb.Store{Files: []*ed3kpb.Signed{s}}
		if kind == ed3kpb.Kind_NOTE {
			st = &ed3kpb.Store{Note: s}
		}
		ans, e := handle(t, x, &ed3kpb.KadRequest{Target: target, Kind: kind, Store: st}, a.peer)
		if e != nil {
			t.Fatal(e)
		}
		return len(ans.Results) == 0
	}
	for _, c := range []struct {
		name  string
		limit int
		rec   func(string) *ed3kpb.Record
	}{
		{"artist", 128, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{Artist: s}} }},
		{"album", 128, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{Album: s}} }},
		{"title", 128, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{Title: s}} }},
		{"codec", 32, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{Codec: s}} }},
		{"audio_langs", 64, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{AudioLangs: s}} }},
		{"sub_langs", 64, func(s string) *ed3kpb.Record { return &ed3kpb.Record{File: &ed3kpb.FileInfo{SubLangs: s}} }},
		{"note text", 512, func(s string) *ed3kpb.Record { return &ed3kpb.Record{Note: &ed3kpb.Note{Text: s}} }},
		{"note nick", 64, func(s string) *ed3kpb.Record { return &ed3kpb.Record{Note: &ed3kpb.Note{Nick: s}} }},
	} {
		kind := ed3kpb.Kind_KEYWORD
		if c.rec("").Note != nil {
			kind = ed3kpb.Kind_NOTE
		}
		at, over := put(kind, c.rec(strings.Repeat("x", c.limit)), 0), put(kind, c.rec(strings.Repeat("x", c.limit+1)), 0)
		t.Logf("%s: %d B stored=%v, %d B stored=%v", c.name, c.limit, at, c.limit+1, over)
		if !at || over {
			t.Errorf("%s: limit %d not kept", c.name, c.limit)
		}
	}
	small, big := put(ed3kpb.Kind_KEYWORD, &ed3kpb.Record{File: &ed3kpb.FileInfo{}}, 200), put(ed3kpb.Kind_KEYWORD, &ed3kpb.Record{File: &ed3kpb.FileInfo{}}, 1000)
	t.Logf("unknown field in Signed: 200 B stored=%v, 1000 B stored=%v", small, big)
	if !small || big {
		t.Error("1 KiB as received not kept")
	}
}
