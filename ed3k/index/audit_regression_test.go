package index

import (
	"context"
	"crypto/rand"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"enode/ed3k/ed3kpb"
	"enode/ed3k/ident"
	"enode/ed3k/sig"
	"enode/ed3k/token"
	"enode/storage"
)

// TestAuditRegressionDualStackBindSource pins the dual-stack family check in
// Index.bindSource (IPv4 peer claiming valid Ep6, IPv6 peer claiming valid Ep4,
// and rejecting mismatched families in Ep6/Ep4).
func TestAuditRegressionDualStackBindSource(t *testing.T) {
	x := newIndex()
	tgt := make([]byte, 16)
	tgt[0] = 0x42

	v4Peer := newPub(t, "81.2.3.4:4662").peer
	validEp6 := ident.EncodeEndpoint(netip.MustParseAddrPort("[2a01:4f8:c0c:1234::1]:4662"))
	badEp6AsV4 := ident.EncodeEndpoint(netip.MustParseAddrPort("81.2.3.5:4662"))

	// Valid dual-stack: IPv4 connection claiming an IPv6 endpoint in Ep6 MUST be accepted.
	ans, e := handle(t, x, &ed3kpb.KadRequest{
		Target: tgt, Kind: ed3kpb.Kind_SOURCE,
		Store: &ed3kpb.Store{Source: &ed3kpb.Peer{Ep6: validEp6}},
	}, v4Peer)
	if e != nil || len(ans.Results) != 0 {
		t.Fatalf("valid IPv4+Ep6 dual-stack source was rejected: ans=%v err=%v", ans.GetResults(), e)
	}

	// Invalid cross-family: IPv4 connection putting an IPv4 endpoint in Ep6 MUST be rejected.
	ans, e = handle(t, x, &ed3kpb.KadRequest{
		Target: tgt, Kind: ed3kpb.Kind_SOURCE,
		Store: &ed3kpb.Store{Source: &ed3kpb.Peer{Ep6: badEp6AsV4}},
	}, v4Peer)
	if e != nil || len(ans.Results) != 1 || ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatalf("IPv4 address stuffed into Ep6 was accepted: ans=%v err=%v", ans.GetResults(), e)
	}

	// Symmetric: IPv6 connection claiming a valid IPv4 endpoint in Ep4 MUST be accepted.
	v6Peer := newPub(t, "[2a01:4f8:c0c:1234::2]:4662").peer
	validEp4 := ident.EncodeEndpoint(netip.MustParseAddrPort("81.2.3.9:4662"))
	ans, e = handle(t, x, &ed3kpb.KadRequest{
		Target: tgt, Kind: ed3kpb.Kind_SOURCE,
		Store: &ed3kpb.Store{Source: &ed3kpb.Peer{Ep4: validEp4}},
	}, v6Peer)
	if e != nil || len(ans.Results) != 0 {
		t.Fatalf("valid IPv6+Ep4 dual-stack source was rejected: ans=%v err=%v", ans.GetResults(), e)
	}
}

// TestAuditRegressionCodecQueryNormalizationAndExtensions pins Query.Codec
// normalization, StrictRecordFields Name/Claim checks, usesSigner NAME/CLAIM,
// and otherRecords accounting for Http/Links/Names/Mail/Proxy/Service.
func TestAuditRegressionCodecQueryNormalizationAndExtensions(t *testing.T) {
	x := New(Config{
		Store:              storage.NewMemoryEngine(),
		Now:                func() time.Time { return now },
		StrictRecordFields: true,
	})
	a := newPub(t, "81.2.3.4:4662")
	root := make([]byte, 32)
	_, _ = rand.Read(root)
	target := token.KeywordTarget(0, "movie")
	body, _ := proto.Marshal(&ed3kpb.Record{
		Expires: uint64(now.Add(time.Hour).Unix()),
		File:    &ed3kpb.FileInfo{Root: root, Size: 1000, Name: "movie.mkv", Codec: "H265", Ed2K: make([]byte, 16)},
	})
	s := sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], body)
	ans, e := handle(t, x, &ed3kpb.KadRequest{
		Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
		Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{s}},
	}, a.peer)
	if e != nil || len(ans.Results) != 0 {
		t.Fatalf("store failed: ans=%v err=%v", ans, e)
	}

	// 1. Uppercase Query.Codec must normalize to match stored "h265".
	found, e := handle(t, x, &ed3kpb.KadRequest{
		Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
		Search: &ed3kpb.Query{Codec: "H265"},
	}, a.peer)
	if e != nil || len(found.Files) != 1 {
		t.Fatalf("Query.Codec='H265' returned %d files (want 1), err=%v", len(found.GetFiles()), e)
	}

	// 2. StrictRecordFields must reject Record carrying Name or Claim extension.
	extBody, _ := proto.Marshal(&ed3kpb.Record{
		Expires: uint64(now.Add(time.Hour).Unix()),
		File:    &ed3kpb.FileInfo{Root: root, Size: 1000, Name: "movie.mkv", Ed2K: make([]byte, 16)},
		Name:    &ed3kpb.Name{},
	})
	sExt := sig.Sign(a.priv, ed3kpb.Kind_KEYWORD, target[:], extBody)
	ans, e = handle(t, x, &ed3kpb.KadRequest{
		Target: target[:], Kind: ed3kpb.Kind_KEYWORD,
		Store: &ed3kpb.Store{Files: []*ed3kpb.Signed{sExt}},
	}, a.peer)
	if e != nil || len(ans.Results) != 1 || ans.Results[0] != ed3kpb.StoreResult_REJECTED {
		t.Fatalf("StrictRecordFields failed to reject Record.Name: ans=%v err=%v", ans.GetResults(), e)
	}

	// 3. usesSigner must include Kind_NAME and Kind_CLAIM (bad 64-byte signer => MALFORMED).
	for _, k := range []ed3kpb.Kind{ed3kpb.Kind_NAME, ed3kpb.Kind_CLAIM} {
		_, e = handle(t, x, &ed3kpb.KadRequest{
			Target: target[:], Kind: k,
			Store: &ed3kpb.Store{Signer: make([]byte, 64)},
		}, a.peer)
		if e == nil || e.Code != ed3kpb.Error_MALFORMED {
			t.Fatalf("kind %v with 64-byte signer: want MALFORMED, got %v", k, e)
		}
	}

	// 4. otherRecords must account for Http/Links/Names/Mail/Proxy/Service (6 extra REJECTED entries).
	ans, e = handle(t, x, &ed3kpb.KadRequest{
		Target: target[:], Kind: ed3kpb.Kind_SOURCE,
		Store: &ed3kpb.Store{
			Source:  &ed3kpb.Peer{},
			Http:    []*ed3kpb.HttpSource{{}},
			Links:   []*ed3kpb.HttpSource{{}},
			Names:   []*ed3kpb.Signed{{}},
			Mail:    [][]byte{{1, 2, 3}},
			Proxy:   &ed3kpb.Signed{},
			Service: &ed3kpb.Signed{},
		},
	}, a.peer)
	if e != nil || len(ans.Results) != 7 {
		t.Fatalf("otherRecords missed Http/Links/Names/Mail/Proxy/Service: got %d results (%v), want 7", len(ans.GetResults()), ans.GetResults())
	}
	_ = context.Background()
}
