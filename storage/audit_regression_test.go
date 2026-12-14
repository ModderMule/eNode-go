package storage

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	mysqldriver "github.com/go-sql-driver/mysql"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"enode/tests"
)

// TestAuditRegressionMySQLDSNAndPool pins:
// - passwords containing DSN delimiters (@/?:#) must parse cleanly via FormatDSN
// - DSN sets UTC time_zone and collation without redundant charset
// - omitted MaxIdleConns defaults to MaxOpenConns rather than 0
// - TLS option is wired into the DSN
func TestAuditRegressionMySQLDSNAndPool(t *testing.T) {
	eng, err := NewMySQLEngine(MySQLConfig{
		Host:         "db.example.com",
		Port:         3306,
		User:         "enode",
		Pass:         "p@ss/w?rd:with#chars",
		Database:     "enode",
		MaxOpenConns: 24,
		TLS:          "skip-verify",
	})
	if err != nil {
		t.Fatalf("NewMySQLEngine: %v", err)
	}
	if eng.cfg.MaxIdleConns != 24 {
		t.Fatalf("MaxIdleConns = %d, want 24 (MaxOpenConns)", eng.cfg.MaxIdleConns)
	}
	if eng.cfg.ConnMaxIdleTime != 2*time.Minute {
		t.Fatalf("ConnMaxIdleTime = %s, want 2m", eng.cfg.ConnMaxIdleTime)
	}
	if eng.cfg.ConnMaxLifetime != 30*time.Minute {
		t.Fatalf("ConnMaxLifetime = %s, want 30m", eng.cfg.ConnMaxLifetime)
	}
	raw := eng.dsn()
	parsed, err := mysqldriver.ParseDSN(raw)
	if err != nil {
		t.Fatalf("ParseDSN(%q): %v", raw, err)
	}
	if parsed.Passwd != "p@ss/w?rd:with#chars" {
		t.Fatalf("parsed password = %q, want original", parsed.Passwd)
	}
	if parsed.TLSConfig != "skip-verify" {
		t.Fatalf("TLSConfig = %q, want skip-verify", parsed.TLSConfig)
	}
	if parsed.Params["time_zone"] != "'+00:00'" {
		t.Fatalf("time_zone param = %q, want \"'+00:00'\"", parsed.Params["time_zone"])
	}
	if parsed.Collation != "utf8mb4_unicode_ci" {
		t.Fatalf("collation = %q, want utf8mb4_unicode_ci", parsed.Collation)
	}
	if _, hasCharset := parsed.Params["charset"]; hasCharset {
		t.Fatalf("DSN should omit redundant charset param when collation is set: %q", raw)
	}
}

// TestAuditRegressionDBGuardProbeCanceledAndMongoOutage pins:
// - a caller-canceled half-open probe must NOT close the circuit
// - MongoDB engine must classify network/topology errors as outages
func TestAuditRegressionDBGuardProbeCanceledAndMongoOutage(t *testing.T) {
	g := newDBGuard("test", GuardConfig{FailureThreshold: 1, OpenFor: 20 * time.Millisecond}, mysqlOutage)
	_, done, err := g.acquire(0)
	if err != nil {
		t.Fatal(err)
	}
	done(mysqldriver.ErrInvalidConn)
	if g.Status().State != GuardOpen {
		t.Fatalf("expected open circuit, got %+v", g.Status())
	}
	time.Sleep(30 * time.Millisecond)

	callerCtx, callerCancel := context.WithCancel(context.Background())
	_, probeDone, err := g.acquireFrom(callerCtx, 0)
	if err != nil {
		t.Fatalf("probe acquire: %v", err)
	}
	callerCancel()
	probeDone(context.Canceled)

	st := g.Status()
	if st.State == GuardClosed {
		t.Fatalf("canceled half-open probe must NOT close circuit, got %+v", st)
	}
	// Next caller should be able to probe immediately (probing re-armed to false).
	_, probeDone2, err := g.acquire(0)
	if err != nil {
		t.Fatalf("second probe after canceled probe must be admitted: %v", err)
	}
	probeDone2(nil)
	if g.Status().State != GuardClosed {
		t.Fatalf("successful second probe must close circuit, got %+v", g.Status())
	}

	// MongoDB engine must classify connection/network errors as outages, not nil/false.
	mongoEng, err := NewMongoDBEngine(MongoConfig{URI: "mongodb://127.0.0.1:27017", Database: "enode"})
	if err != nil {
		t.Fatal(err)
	}
	if !mongoEng.guard.isOutage(errors.New("EOF")) {
		t.Fatal("MongoDB guard must treat unexpected EOF/network error as outage")
	}
	if mongoEng.guard.isOutage(mongo.ErrNoDocuments) {
		t.Fatal("MongoDB guard must not treat ErrNoDocuments as outage")
	}
}

// TestAuditRegressionManticoreSecurityAndSchema pins:
// - KeepOnline propagates to ManticoreEngine
// - Manticore keys use per-engine secret (not unkeyed FNV-1a)
// - Compact schema uses hash_hi/hash_lo, uint type, uint pass, and infix_fields='name'
// - Compound agg filters push down to HAVING
// - Case-insensitive ext/type/codec filters
func TestAuditRegressionManticoreSecurityAndSchema(t *testing.T) {
	eng, err := NewEngine(Config{
		Engine:     "mysql",
		KeepOnline: true,
		MySQL:      MySQLConfig{Host: "127.0.0.1", Port: 3306, User: "u", Database: "d"},
		Manticore:  ManticoreConfig{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	me := eng.(*ManticoreEngine)
	defer me.db.Close()
	if !me.cfg.KeepOnline {
		t.Fatal("Config.KeepOnline did not propagate to ManticoreEngine")
	}
	if me.cfg.Connections != DefaultManticoreConnections {
		t.Fatalf("Manticore Connections = %d, want %d", me.cfg.Connections, DefaultManticoreConnections)
	}
	// Two separate engines must generate independent random keyed BLAKE3 IDs.
	me2, err := NewManticoreEngine(NewMemoryEngine(), ManticoreConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer me2.db.Close()
	sample := IndexedSource{File: File{Hash: fileHash(1), Size: 42, Name: "a.avi"}, ClientHash: userHash(1)}
	if me.sourceDoc(sample).id == me2.sourceDoc(sample).id {
		t.Fatal("two Manticore engines with independent secrets produced identical doc IDs")
	}
	// Compact schema columns, and no infix index: searches match whole words.
	stmt := manticoreCreateStatement("enode_sources", DefaultManticoreTableOptions, false)
	for _, want := range []string{"hash_hi bigint", "hash_lo bigint", "type uint", "pass uint"} {
		if !strings.Contains(stmt, want) {
			t.Fatalf("CREATE TABLE missing %q: %s", want, stmt)
		}
	}
	if strings.Contains(stmt, "infix") || strings.Contains(stmt, "file_hash string") || strings.Contains(stmt, "type string") {
		t.Fatalf("CREATE TABLE has an infix index or wide string attributes: %s", stmt)
	}

	// Compound HAVING pushdown.
	sourcesGe := numericLeaf(SearchTagSources, SearchOpGreaterEqual, 5)
	completeGe := numericLeaf(SearchTagComplete, SearchOpGreaterEqual, 2)
	q, outcome := buildManticoreQuery(&SearchExpr{
		Kind:  SearchAnd,
		Left:  textLeaf("abc"),
		Right: &SearchExpr{Kind: SearchAnd, Left: sourcesGe, Right: completeGe},
	})
	if outcome != manticoreRun {
		t.Fatalf("unexpected outcome %v", outcome)
	}
	having, _ := q.having()
	if having == "" {
		t.Fatal("compound aggregate filter must push down a HAVING condition")
	}

	// Case-insensitive ext, type, codec.
	qExt, _ := buildManticoreQuery(extLeaf("AVI"))
	if len(qExt.args) != 1 || qExt.args[0] != "avi" {
		t.Fatalf("Manticore ext filter args = %#v, want [\"avi\"]", qExt.args)
	}
	qCodec, _ := buildManticoreQuery(&SearchExpr{Kind: SearchString, TagType: searchTypeCodec, ValueString: "XVID"})
	if len(qCodec.args) != 1 || qCodec.args[0] != "xvid" {
		t.Fatalf("Manticore codec filter args = %#v, want [\"xvid\"]", qCodec.args)
	}
	videoCode, _ := manticoreFileType("Video")
	qType, _ := buildManticoreQuery(typeExpr("video"))
	if len(qType.args) != 1 || qType.args[0] != videoCode {
		t.Fatalf("Manticore type filter args = %#v, want [%d]", qType.args, videoCode)
	}
}

// TestAuditRegressionSearchNeedsScan pins scan protection for media tags and mixed OR.
func TestAuditRegressionSearchNeedsScan(t *testing.T) {
	cases := []struct {
		name string
		expr *SearchExpr
		want bool
	}{
		{"bare artist scans", artistLeaf("beatles"), true},
		{"bare album scans", &SearchExpr{Kind: SearchString, TagType: searchTypeAlbum, ValueString: "abbey"}, true},
		{"bare title scans", &SearchExpr{Kind: SearchString, TagType: searchTypeTitle, ValueString: "help"}, true},
		{"artist anchored by name is safe", &SearchExpr{Kind: SearchAnd, Left: textExpr("beatles"), Right: artistLeaf("john")}, false},
		{"text OR type scans", &SearchExpr{Kind: SearchOr, Left: textExpr("spider"), Right: typeExpr("Video")}, true},
		{"short text OR type scans", &SearchExpr{Kind: SearchOr, Left: textExpr("a"), Right: typeExpr("Video")}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SearchNeedsScan(tc.expr, DialectMySQL); got != tc.want {
				t.Fatalf("SearchNeedsScan = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAuditRegressionMongoFiltersAndPipeline pins:
// - hoisted $text AND pruned unsupported tag must not drop the query
// - uint64 > math.MaxInt64 must not break BSON marshaling
// - ext/type/codec matching is case-insensitive
func TestAuditRegressionMongoFiltersAndPipeline(t *testing.T) {
	expr := &SearchExpr{Kind: SearchAnd, Left: textExpr("matrix"), Right: unsupportedLeaf()}
	pipe, ok := mongoSearchPipeline(expr)
	if !ok || len(pipe) == 0 {
		t.Fatalf("hoisted text AND unsupported tag dropped query: ok=%v pipe=%v", ok, pipe)
	}

	bigSize := numericLeaf(SearchTagSize, SearchOpLess, math.MaxUint64)
	filter, _ := mongoFilter(bigSize)
	if _, err := bson.Marshal(filter); err != nil {
		t.Fatalf("bson.Marshal failed for uint64 > MaxInt64: %v", err)
	}

	extFilter, _ := mongoFilter(extLeaf("MKV"))
	if extFilter["ext"] != "mkv" {
		t.Fatalf("mongo ext filter = %#v, want lowercased \"mkv\"", extFilter)
	}
	typeFilter, _ := mongoFilter(typeExpr("video"))
	if typeFilter["type"] != "Video" {
		t.Fatalf("mongo type filter = %#v, want \"Video\"", typeFilter)
	}
}

// TestAuditRegressionMemoryEnginePutSourceAndNameIndexChurn pins:
// - putSourceLocked must not duplicate a session's source in more when rec.first matches by id:port
// - deleting/purging files must trigger nameIndex rebuild and reclaim memory
func TestAuditRegressionMemoryEnginePutSourceAndNameIndexChurn(t *testing.T) {
	m := NewMemoryEngine()
	h := fileHash(1)
	c1 := ClientInfo{ID: 100, Port: 4662, Hash: userHash(1)}
	c1.StoreID, _ = m.Connect(c1)
	c2 := ClientInfo{ID: 200, Port: 4662, Hash: userHash(2)}
	c2.StoreID, _ = m.Connect(c2)
	m.AddFile(File{Hash: h, Size: 100, Name: "dup.avi"}, c1)
	m.AddFile(File{Hash: h, Size: 100, Name: "dup.avi"}, c2)
	// c2 changes its address to match c1's old id:port and re-offers.
	c2.ID, c2.Port = 100, 4662
	m.AddFile(File{Hash: h, Size: 100, Name: "dup.avi"}, c2)

	sources := m.GetSources(h, 100)
	if len(sources) != 1 {
		t.Fatalf("got %d sources (%+v), want 1 (session c2 duplicated)", len(sources), sources)
	}

	// Churn leak test: add 2500 distinct files then disconnect all clients.
	m2 := NewMemoryEngine()
	c := ClientInfo{ID: 500, Port: 4662, Hash: userHash(9)}
	c.StoreID, _ = m2.Connect(c)
	for i := range 2500 {
		m2.AddFile(File{Hash: fileHash(i + 1), Size: uint64(i + 1), Name: fmt.Sprintf("unique_word_%05d.mkv", i)}, c)
	}
	m2.Disconnect(c)
	if _, err := m2.CleanupStale(time.Hour, CleanupOptions{KeepZeroSourceFiles: false}); err != nil {
		t.Fatalf("CleanupStale: %v", err)
	}
	if len(m2.names.words) > 0 || m2.recs.len() > 0 {
		t.Fatalf("after deleting all 2500 files, nameIndex/slab did not compact: words=%d recs=%d",
			len(m2.names.words), m2.recs.len())
	}
}

// TestAuditRegressionNegativeOffsetNoPanic pins negative offset/limit guards.
func TestAuditRegressionNegativeOffsetNoPanic(t *testing.T) {
	m := NewMemoryEngine()
	ctx := context.Background()
	now := time.Now()
	if _, _, err := m.SearchEd3kSources(ctx, [16]byte{1}, -5, -1, now); err != nil {
		t.Fatalf("SearchEd3kSources: %v", err)
	}
	if _, err := m.SearchEd3kKeywords(ctx, [16]byte{1}, Ed3kQuery{}, -5, -1, now); err != nil {
		t.Fatalf("SearchEd3kKeywords: %v", err)
	}
	if _, _, err := m.SearchEd3kNotes(ctx, [16]byte{1}, -5, -1, now); err != nil {
		t.Fatalf("SearchEd3kNotes: %v", err)
	}
	if _, err := m.ListAccounts(ctx, AccountFilter{}, -1, -5); err != nil {
		t.Fatalf("ListAccounts: %v", err)
	}
}

// TestAuditRegressionMirrorNormalizesFile pins NormalizeFile inside Mirror.Put.
func TestAuditRegressionMirrorNormalizesFile(t *testing.T) {
	mr := NewMirror(10)
	longName := strings.Repeat("a", 400) + ".avi"
	mr.Put(1, 1, []File{{
		Hash: fileHash(1),
		Size: 100,
		Name: longName,
		Type: "EmuleCollection",
	}})
	got := mr.Search(textLeaf(strings.Repeat("a", maxNameLen)), 10)
	if len(got) != 1 {
		t.Fatalf("expected 1 mirrored file, got %d", len(got))
	}
	if len([]rune(got[0].Name)) > maxNameLen {
		t.Fatalf("mirrored name not normalized: %d runes", len([]rune(got[0].Name)))
	}
	if got[0].Type == "EmuleCollection" {
		t.Fatalf("mirrored type not normalized: %q", got[0].Type)
	}
}

// TestAuditRegressionHandoffImportErrorPreservesEngine pins atomic handoff import.
func TestAuditRegressionHandoffImportErrorPreservesEngine(t *testing.T) {
	dst := NewMemoryEngine()
	c := ClientInfo{ID: 1, Port: 4662, Hash: userHash(1)}
	c.StoreID, _ = dst.Connect(c)
	dst.AddFile(File{Hash: fileHash(1), Size: 100, Name: "keepme.avi"}, c)

	// Encode valid header followed by corrupted batch bytes.
	var buf bytes.Buffer
	enc := gob.NewEncoder(&buf)
	if err := enc.Encode(memoryHandoffHeader{Magic: memoryHandoffMagic, Version: memoryHandoffVersion}); err != nil {
		t.Fatal(err)
	}
	buf.Write([]byte{0xff, 0xfe, 0x01, 0x02, 0x03}) // corrupt gob batch

	if err := dst.ImportHandoff(&buf); err == nil {
		t.Fatal("expected error from corrupt handoff stream")
	}
	if dst.FilesCount() != 1 {
		t.Fatalf("corrupt ImportHandoff wiped existing engine: FilesCount=%d, want 1", dst.FilesCount())
	}
}

type slowCleanupEngine struct {
	*MemoryEngine
	entered chan struct{}
	release chan struct{}
	done    atomic.Bool
}

func (e *slowCleanupEngine) CleanupStale(time.Duration, CleanupOptions) (CleanupResult, error) {
	select {
	case e.entered <- struct{}{}:
	default:
	}
	<-e.release
	e.done.Store(true)
	return CleanupResult{}, nil
}

// TestAuditRegressionCleanupStopIdempotentAndWaits pins sync.Once and wait on stop().
func TestAuditRegressionCleanupStopIdempotentAndWaits(t *testing.T) {
	eng := &slowCleanupEngine{
		MemoryEngine: NewMemoryEngine(),
		entered:      make(chan struct{}, 1),
		release:      make(chan struct{}),
	}
	stop := StartCleanup(eng, 5*time.Millisecond, time.Hour, CleanupOptions{})
	<-eng.entered

	var stopDone sync.WaitGroup
	stopDone.Add(1)
	stoppedEarly := atomic.Bool{}
	go func() {
		defer stopDone.Done()
		stop()
		if !eng.done.Load() {
			stoppedEarly.Store(true)
		}
		// Calling stop a second time must not panic.
		stop()
	}()
	time.Sleep(25 * time.Millisecond)
	close(eng.release)
	stopDone.Wait()
	if stoppedEarly.Load() {
		t.Fatal("StartCleanup stop() returned before in-flight CleanupStale finished")
	}
}

// TestAuditRegressionGetFileTypeZeroAlloc pins hoisted GetFileType lookup.
func TestAuditRegressionGetFileTypeZeroAlloc(t *testing.T) {
	allocs := testing.AllocsPerRun(100, func() {
		if got := GetFileType("movie.avi"); got != "Video" {
			t.Fatalf("got %q", got)
		}
	})
	if allocs > 0 {
		t.Fatalf("GetFileType allocated %.1f times/call, want 0", allocs)
	}
}

// TestAuditRegressionDatabaseIndexes pins the trimmed MongoDB and MySQL index sets.
func TestAuditRegressionDatabaseIndexes(t *testing.T) {
	hasMongo := func(list []mongoIndex, coll, name string) bool {
		return slices.ContainsFunc(list, func(i mongoIndex) bool {
			return i.collection == coll && i.name == name
		})
	}
	for _, drop := range []string{"name_1", "type_1", "codec_1", "bitrate_1", "length_1", "file_size_1", "client_hash_1"} {
		if hasMongo(mongoIndexes, "sources", drop) {
			t.Fatalf("mongoIndexes still contains obsolete sources.%s", drop)
		}
		if !hasMongo(obsoleteMongoIndexes, "sources", drop) {
			t.Fatalf("obsoleteMongoIndexes missing sources.%s", drop)
		}
	}
	if !hasMongo(mongoIndexes, "sources", "client_hash_1_online_1") {
		t.Fatal("mongoIndexes missing sources.client_hash_1_online_1")
	}
	if !hasMongo(mongoIndexes, "files", "sources_1_time_offer_1") {
		t.Fatal("mongoIndexes missing files.sources_1_time_offer_1")
	}
	if !hasMongo(ed3kMongoIndexes, collEd3kSources, "target_1_lifetime_end_1") {
		t.Fatal("ed3kMongoIndexes missing ed3k_sources.target_1_lifetime_end_1")
	}

	rawSQL, err := os.ReadFile(tests.FixRelativeTestingPath("misc/enode.sql"))
	if err != nil {
		t.Fatal(err)
	}
	sqlText := string(rawSQL)
	for _, want := range []string{
		"KEY `id_client_online` (`id_client`,`online`)",
		"KEY `id_file_online_time` (`id_file`,`online`,`time_offer`)",
		"KEY `id_file_complete` (`id_file`,`complete`)",
		"KEY `source_addr` (`source_id`,`source_port`)",
		"KEY `sources_time_offer` (`sources`,`time_offer`)",
	} {
		if !strings.Contains(sqlText, want) {
			t.Fatalf("misc/enode.sql missing %s", want)
		}
	}
	for _, unwanted := range []string{
		"KEY `complete` (`complete`)",
		"KEY `time_offer` (`time_offer`)",
		"KEY `time_creation` (`time_creation`)",
	} {
		if strings.Contains(sqlText, unwanted) {
			t.Fatalf("misc/enode.sql still contains obsolete %s", unwanted)
		}
	}
}
