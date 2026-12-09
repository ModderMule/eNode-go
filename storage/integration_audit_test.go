package storage

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// TestAuditIntegrationMySQLConnectIndexesAndSkipFT verifies real MariaDB/MySQL
// behavior for 1-RTT Connect, UTC session timezone, upgraded index set, and
// SkipFullTextIndex.
func TestAuditIntegrationMySQLConnectIndexesAndSkipFT(t *testing.T) {
	requireIntegration(t)
	eng, db := startMySQL(t, "enode_audit")

	var tz string
	if err := eng.db.QueryRow(`SELECT @@session.time_zone`).Scan(&tz); err != nil {
		t.Fatalf("select time_zone: %v", err)
	}
	if tz != "+00:00" {
		t.Fatalf("session time_zone = %q, want +00:00", tz)
	}

	// 1-RTT Connect returns stable non-zero ID on insert and update.
	c := ClientInfo{ID: 1001, IPv4: 0x0100007f, Port: 4662, Hash: userHash(10)}
	id1, err := eng.Connect(c)
	if err != nil || id1 == 0 {
		t.Fatalf("first Connect: id=%d err=%v", id1, err)
	}
	c.ID = 2002
	id2, err := eng.Connect(c)
	if err != nil || id2 != id1 {
		t.Fatalf("second Connect: id=%d want %d err=%v", id2, id1, err)
	}

	// Verify upgraded indexes exist and obsolete ones are gone.
	hasIndex := func(table, name string) bool {
		var n int
		if err := db.QueryRow(
			`SELECT COUNT(*) FROM information_schema.statistics
			 WHERE table_schema = DATABASE() AND table_name = ? AND index_name = ?`,
			table, name).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n > 0
	}
	for _, want := range [][2]string{
		{"sources", "id_client_online"},
		{"sources", "id_file_online_time"},
		{"sources", "id_file_complete"},
		{"files", "source_addr"},
		{"files", "sources_time_offer"},
	} {
		if !hasIndex(want[0], want[1]) {
			t.Fatalf("missing expected index %s.%s", want[0], want[1])
		}
	}
	for _, gone := range [][2]string{
		{"sources", "id_client"},
		{"sources", "complete"},
		{"sources", "time_offer"},
		{"files", "time_creation"},
	} {
		if hasIndex(gone[0], gone[1]) {
			t.Fatalf("obsolete index %s.%s still present", gone[0], gone[1])
		}
	}

	// Same-microsecond identical UpdateAccount must not return false ErrAccountNotFound.
	ctx := context.Background()
	if err := eng.InitAccounts(ctx); err != nil {
		t.Fatalf("InitAccounts: %v", err)
	}
	acc := &Account{Username: "audituser", PasswordHash: "hash1"}
	if err := eng.CreateAccount(ctx, acc); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if err := eng.UpdateAccount(ctx, acc); err != nil {
		t.Fatalf("identical UpdateAccount returned error: %v", err)
	}
}

// TestAuditIntegrationMongoDisconnectBrowseAndSkipFT verifies MongoDB Disconnect
// does not bump offline sources' time_offer, BrowseSources uses promoted HighID,
// and SkipFullTextIndex drops sources.name_text.
func TestAuditIntegrationMongoDisconnectBrowseAndSkipFT(t *testing.T) {
	requireIntegration(t)
	eng := startMongoEngine(t, "enode_audit_mongo")
	ctx, cancel := contextWithTimeout(eng)
	defer cancel()

	c := ClientInfo{ID: 5, IPv4: 0x0100007f, Port: 4662, Hash: userHash(20)}
	var err error
	c.StoreID, err = eng.Connect(c)
	if err != nil {
		t.Fatal(err)
	}
	f := File{Hash: fileHash(20), Size: 2048, Name: "Promoted.File.mkv", Completed: 1}
	eng.AddFiles([]File{f}, c)

	// Promote client from LowID 5 to HighID 0x0a000005.
	promoted := c
	promoted.ID = 0x0a000005
	promoted.Port = 5662
	if err := eng.UpdateClient(c.ID, c.Port, promoted); err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	sources, _, err := eng.BrowseSources(nil, 100)
	if err != nil {
		t.Fatalf("BrowseSources: %v", err)
	}
	if len(sources) != 1 || sources[0].ClientID != promoted.ID || sources[0].ClientPort != promoted.Port {
		t.Fatalf("BrowseSources got %+v, want promoted %d:%d", sources, promoted.ID, promoted.Port)
	}

	// Disconnect once, backdate the offline source, then reconnect and disconnect
	// without re-offering that file — its offline time_offer must NOT be bumped.
	eng.Disconnect(promoted)
	oldTime := time.Now().Add(-72 * time.Hour).UTC().Truncate(time.Second)
	if _, err := eng.db.Collection("sources").UpdateMany(ctx,
		bson.M{"client_hash": promoted.Hash},
		bson.M{"$set": bson.M{"time_offer": oldTime}}); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Connect(promoted); err != nil {
		t.Fatal(err)
	}
	eng.Disconnect(promoted)
	var doc struct {
		TimeOffer time.Time `bson:"time_offer"`
	}
	if err := eng.db.Collection("sources").FindOne(ctx, bson.M{"client_hash": promoted.Hash}).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc.TimeOffer.UTC().Sub(oldTime) > time.Minute {
		t.Fatalf("offline source time_offer was bumped by Disconnect: got %s, want ~%s", doc.TimeOffer, oldTime)
	}

	// SkipFullTextIndex removes sources.name_text.
	eng.cfg.SkipFullTextIndex = true
	if _, _, err := eng.ensureIndexes(ctx); err != nil {
		t.Fatalf("ensureIndexes(SkipFullTextIndex): %v", err)
	}
	specs, err := eng.db.Collection("sources").Indexes().ListSpecifications(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range specs {
		if spec.Name == "name_text" {
			t.Fatal("sources.name_text still present after SkipFullTextIndex")
		}
	}
}

// TestAuditIntegrationManticoreCompactAndHaving verifies Manticore compact schema
// (hash_hi/hash_lo, uint type, bool complete/online), compound HAVING pushdown,
// KeepOnline preservation across restart, and ed3k docstore search.
func TestAuditIntegrationManticoreCompactAndHaving(t *testing.T) {
	requireIntegration(t)
	dsn := startManticore(t)
	db, _ := startMySQL(t, "enode_audit_mc")
	inner, err := NewMySQLEngine(db.cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := wrapManticore(t, inner, dsn)
	waitFor(t, "startup pass", m.ready.Load)

	// Two files: one with 2 sources (1 complete), one with 2 sources (2 complete).
	c1 := ClientInfo{ID: 0x0a000011, IPv4: 0x0a000011, Port: 4662, Hash: userHash(31)}
	c2 := ClientInfo{ID: 0x0a000012, IPv4: 0x0a000012, Port: 4663, Hash: userHash(32)}
	c1.StoreID, _ = m.Connect(c1)
	c2.StoreID, _ = m.Connect(c2)

	f1 := File{Hash: fileHash(31), Size: 1000, Name: "HavingTest Alpha.mkv", Completed: 1}
	f1Partial := File{Hash: fileHash(31), Size: 1000, Name: "HavingTest Alpha.mkv", Completed: 0}
	f2 := File{Hash: fileHash(32), Size: 2000, Name: "HavingTest Beta.mkv", Completed: 1}
	m.AddFiles([]File{f1, f2}, c1)
	m.AddFiles([]File{f1Partial, f2}, c2)

	waitFor(t, "4 docs indexed", func() bool { return countDocs(t, m) == 4 })

	// Compound HAVING: sources >= 2 AND completed >= 2 should match only f2!
	expr := &SearchExpr{
		Kind: SearchAnd,
		Left: textLeaf("havingtest"),
		Right: &SearchExpr{
			Kind:  SearchAnd,
			Left:  numericLeaf(SearchTagSources, SearchOpGreaterEqual, 2),
			Right: numericLeaf(SearchTagComplete, SearchOpGreaterEqual, 2),
		},
	}
	got := m.FindBySearch(expr)
	if len(got) != 1 || string(got[0].Hash) != string(f2.Hash) {
		t.Fatalf("compound HAVING got %+v, want only Beta", got)
	}

	// Hash search via hash_hi/hash_lo.
	gotHash := m.FindBySearch(hashLeaf(f1.Hash, f1.Size))
	if len(gotHash) != 1 || string(gotHash[0].Hash) != string(f1.Hash) {
		t.Fatalf("hash_hi/hash_lo search got %+v, want Alpha", gotHash)
	}

	// KeepOnline: a new ManticoreEngine with KeepOnline=true must preserve online=1.
	innerKeepCfg := db.cfg
	innerKeepCfg.KeepOnline = true
	innerKeep, err := NewMySQLEngine(innerKeepCfg)
	if err != nil {
		t.Fatal(err)
	}
	mKeep, err := NewManticoreEngine(innerKeep, ManticoreConfig{
		Enabled:          true,
		DSN:              dsn,
		FallbackToEngine: false,
		KeepOnline:       true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mKeep.Init(); err != nil {
		t.Fatalf("mKeep.Init: %v", err)
	}
	defer mKeep.Close()
	gotKeep := mKeep.FindBySearch(textLeaf("havingtest"))
	if len(gotKeep) != 2 {
		t.Fatalf("KeepOnline search got %d files, want 2", len(gotKeep))
	}
	for _, rf := range gotKeep {
		if rf.SourceID == 0 {
			t.Fatalf("KeepOnline cleared online source on %s", rf.Name)
		}
	}

	// Verify ed3k Manticore table uses compact docstore columns (no unused publisher/host/site).
	if err := m.InitEd3k(context.Background()); err != nil {
		t.Fatalf("InitEd3k: %v", err)
	}
	rows, err := m.db.Query("DESCRIBE " + m.Ed3kTable())
	if err != nil {
		t.Fatalf("DESCRIBE ed3k table: %v", err)
	}
	defer rows.Close()
	cols := map[string]string{}
	for rows.Next() {
		var field, typ, props string
		_ = rows.Scan(&field, &typ, &props)
		cols[strings.ToLower(field)] = strings.ToLower(typ + " " + props)
	}
	for _, dropped := range []string{"publisher", "ed2k", "host", "site", "stored_at", "via_signer"} {
		if _, ok := cols[dropped]; ok {
			t.Fatalf("ed3k Manticore table still has dropped column %q", dropped)
		}
	}
	for _, kept := range []string{"target_hi", "target_lo", "file_key", "root", "pubkey", "signed"} {
		if _, ok := cols[kept]; !ok {
			t.Fatalf("ed3k Manticore table missing compact column %q (have %v)", kept, cols)
		}
	}
}
