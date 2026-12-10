package dblatency

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"enode/ed2k"
	"enode/ed3k/ed3kpb"
	"enode/ed3k/ident"
	"enode/ed3k/index"
	"enode/ed3k/sig"
	"enode/ed3k/token"
	"enode/storage"
	"enode/tests"

	_ "github.com/go-sql-driver/mysql"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"google.golang.org/protobuf/proto"
)

// Part 3 remote-database and Manticore latency benchmark suite.
//
// Runs against the containers started by the project's existing docker scripts:
//   ./scripts/docker-mariadb.sh    (127.0.0.1:13306)
//   ./scripts/docker-mongodb.sh    (127.0.0.1:37017)
//   ./scripts/docker-manticore.sh  (127.0.0.1:19306)
//
// Run with:
//   ENODE_DOCKER_SCRIPTS=1 ENODE_BENCH_RTT_MS=15 go test -v ./tests/dblatency -run TestPart3

func benchRTT(t *testing.T) time.Duration {
	t.Helper()
	if os.Getenv("ENODE_DOCKER_SCRIPTS") != "1" {
		t.Skip("set ENODE_DOCKER_SCRIPTS=1 with ./scripts/docker-{mariadb,mongodb,manticore}.sh running")
	}
	ms := 15
	if v := os.Getenv("ENODE_BENCH_RTT_MS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			t.Fatalf("invalid ENODE_BENCH_RTT_MS=%q", v)
		}
		ms = n
	}
	return time.Duration(ms) * time.Millisecond
}

func waitTCPReady(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("backend %s not reachable — start it with ./scripts/docker-*.sh", addr)
}

func connectScriptMariaDB(t *testing.T, dbName string, rtt time.Duration) (*storage.MySQLEngine, *rttProxy, *sql.DB) {
	t.Helper()
	const backend = "127.0.0.1:13306"
	waitTCPReady(t, backend)

	admin, err := sql.Open("mysql", "root:root@tcp("+backend+")/")
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if err = admin.Ping(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("mariadb ping failed: %v", err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	if _, err := admin.Exec("DROP DATABASE IF EXISTS " + dbName); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec("CREATE DATABASE " + dbName + " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close()

	direct, err := sql.Open("mysql", "root:root@tcp("+backend+")/"+dbName+"?parseTime=true")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = direct.Exec("DROP DATABASE IF EXISTS " + dbName)
		_ = direct.Close()
	})

	proxy := startProxy(t, backend, mysqlFrames{})
	host, port, _ := net.SplitHostPort(proxy.addr())
	engine, err := storage.NewMySQLEngine(storage.MySQLConfig{
		Host: host, Port: mustAtoi(t, port), User: "root", Pass: "root", Database: dbName,
		MaxOpenConns: 8, MaxIdleConns: 8,
		SchemaFile: tests.FixRelativeTestingPath("misc/enode.sql"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Init(); err != nil {
		t.Fatalf("mysql init: %v", err)
	}
	if err := engine.InitEd3k(context.Background()); err != nil {
		t.Fatalf("mysql init ed3k: %v", err)
	}
	if err := engine.InitAccounts(context.Background()); err != nil {
		t.Fatalf("mysql init accounts: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	proxy.setRTT(rtt)
	return engine, proxy, direct
}

func connectScriptMongoDB(t *testing.T, dbName string, rtt time.Duration) (*storage.MongoDBEngine, *rttProxy, *mongo.Database) {
	t.Helper()
	const backend = "127.0.0.1:37017"
	waitTCPReady(t, backend)

	directClient, err := mongo.Connect(options.Client().ApplyURI("mongodb://" + backend + "/?directConnection=true"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := directClient.Database(dbName).Drop(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		_ = directClient.Database(dbName).Drop(cctx)
		_ = directClient.Disconnect(cctx)
	})

	proxy := startProxy(t, backend, mongoFrames{})
	engine, err := storage.NewMongoDBEngine(storage.MongoConfig{
		URI:         fmt.Sprintf("mongodb://%s/?directConnection=true", proxy.addr()),
		Database:    dbName,
		Timeout:     30 * time.Second,
		MinPoolSize: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Init(); err != nil {
		t.Fatalf("mongo init: %v", err)
	}
	if err := engine.InitEd3k(context.Background()); err != nil {
		t.Fatalf("mongo init ed3k: %v", err)
	}
	if err := engine.InitAccounts(context.Background()); err != nil {
		t.Fatalf("mongo init accounts: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	proxy.setRTT(rtt)
	return engine, proxy, directClient.Database(dbName)
}

func connectScriptManticore(t *testing.T, inner storage.Engine, table string, rtt time.Duration) (*storage.ManticoreEngine, *rttProxy) {
	t.Helper()
	const backend = "127.0.0.1:19306"
	waitTCPReady(t, backend)

	proxy := startProxy(t, backend, mysqlFrames{})
	m, err := storage.NewManticoreEngine(inner, storage.ManticoreConfig{
		Enabled:          true,
		DSN:              "tcp(" + proxy.addr() + ")/",
		Table:            table,
		Timeout:          5 * time.Second,
		BatchSize:        500,
		QueueSize:        20000,
		Connections:      8,
		Recreate:         true,
		FallbackToEngine: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.setRTT(rtt)
	return m, proxy
}

func logP3(t *testing.T, name string, before, after proxyCounts, elapsed time.Duration) {
	t.Helper()
	d := after.since(before)
	t.Logf("BENCH | %-44s | rtt=%4d | wall=%9s | up=%7dB down=%7dB | %s",
		name, d.roundTrips, elapsed.Round(100*time.Microsecond), d.bytesUp, d.bytesDown, d)
}

type noopUDPConn struct {
	mu      sync.Mutex
	replies int
}

func (c *noopUDPConn) WriteToUDP(b []byte, _ *net.UDPAddr) (int, error) {
	c.mu.Lock()
	c.replies++
	c.mu.Unlock()
	return len(b), nil
}

func (c *noopUDPConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4665}
}

func (c *noopUDPConn) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.replies
}

func buildGlobGetSourcesPacket(hashes [][]byte) []byte {
	buf := make([]byte, 2+len(hashes)*16)
	buf[0] = ed2k.PrED2K
	buf[1] = ed2k.OpGlobGetSources
	for i, h := range hashes {
		copy(buf[2+i*16:], h)
	}
	return buf
}

func buildGlobServStatReqPacket() []byte {
	return []byte{ed2k.PrED2K, ed2k.OpGlobServStatReq, 0x11, 0x22, 0x33, 0x44}
}

func buildLoginWire(t *testing.T, hash []byte, port uint16) []byte {
	t.Helper()
	buf, err := ed2k.MakePacket(ed2k.PrED2K, []ed2k.PacketItem{
		{Type: ed2k.TypeUint8, Value: ed2k.OpLoginRequest},
		{Type: ed2k.TypeHash, Value: hash},
		{Type: ed2k.TypeUint32, Value: uint32(0)},
		{Type: ed2k.TypeUint16, Value: port},
		{Type: ed2k.TypeTags, Value: []ed2k.Tag{}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func runOneTCPLoginAndDisconnect(t *testing.T, rt *ed2k.ServerRuntime, hash []byte) {
	t.Helper()
	sConn, cConn := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.TCPHandler(false)(sConn)
	}()
	wire := buildLoginWire(t, hash, 4662)
	if _, err := cConn.Write(wire); err != nil {
		t.Fatal(err)
	}
	// Read server's login response (OP_SERVERMESSAGE + OP_IDCHANGE + OP_SERVERSTATUS + OP_SERVERIDENT).
	_ = cConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	tmp := make([]byte, 4096)
	_, _ = cConn.Read(tmp)
	_ = cConn.Close()
	<-done
}

func buildEd3kKeywordStoreReq(t *testing.T, n int, word string, now time.Time) (*ed3kpb.KadRequest, index.Peer, [16]byte, ed25519.PrivateKey) {
	t.Helper()
	pk, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peer := index.Peer{
		ID:     ident.NodeIDOf(pk),
		Key:    pk,
		Remote: netip.MustParseAddrPort("81.2.3.4:4662"),
		ED2K:   true,
		Open:   true,
		Conn:   "bench-conn-0",
	}
	target := token.KeywordTarget(0, word)
	signed := make([]*ed3kpb.Signed, n)
	for i := range n {
		root := make([]byte, 32)
		binary.BigEndian.PutUint64(root[24:], uint64(i+1))
		ed2kHash := make([]byte, 16)
		binary.BigEndian.PutUint64(ed2kHash[8:], uint64(i+1))
		body, err := proto.Marshal(&ed3kpb.Record{
			Expires: uint64(now.Add(2 * time.Hour).Unix()),
			File: &ed3kpb.FileInfo{
				Root: root,
				Size: uint64(10_000_000 + i),
				Name: fmt.Sprintf("bench %s release %04d.mkv", word, i),
				Ed2K: ed2kHash,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		signed[i] = sig.Sign(priv, ed3kpb.Kind_KEYWORD, target[:], body)
	}
	req := &ed3kpb.KadRequest{
		Target: target[:],
		Kind:   ed3kpb.Kind_KEYWORD,
		Store:  &ed3kpb.Store{Files: signed},
	}
	return req, peer, target, priv
}

func TestPart3MariaDBRemoteLatency(t *testing.T) {
	rtt := benchRTT(t)
	engine, proxy, direct := connectScriptMariaDB(t, "enode_p3_bench", rtt)
	t.Logf("input: MariaDB localhost:13306 via rttProxy RTT=%s (8 max conns)", rtt)

	// Seed 2 clients and 200 files at RTT=0 for read tests.
	proxy.setRTT(0)
	c1 := storage.ClientInfo{ID: 0x01010101, IPv4: 0x01010101, Port: 4662, Hash: benchHash('M', 1)}
	var err error
	if c1.StoreID, err = engine.Connect(c1); err != nil {
		t.Fatal(err)
	}
	seedFiles := benchFiles('m', 0, 200)
	engine.AddFiles(seedFiles, c1)

	// Extra clients for disconnect/update/cleanup tests.
	zeroClient := storage.ClientInfo{ID: 0x02010101, IPv4: 0x02010101, Port: 4662, Hash: benchHash('M', 2)}
	if zeroClient.StoreID, err = engine.Connect(zeroClient); err != nil {
		t.Fatal(err)
	}
	sharerClient := storage.ClientInfo{ID: 0x03010101, IPv4: 0x03010101, Port: 4662, Hash: benchHash('M', 3)}
	if sharerClient.StoreID, err = engine.Connect(sharerClient); err != nil {
		t.Fatal(err)
	}
	engine.AddFiles(benchFiles('s', 0, 200), sharerClient)

	// Stale client with 500 files for CleanupStale.
	staleClient := storage.ClientInfo{ID: 0x04010101, IPv4: 0x04010101, Port: 4662, Hash: benchHash('M', 4)}
	if staleClient.StoreID, err = engine.Connect(staleClient); err != nil {
		t.Fatal(err)
	}
	engine.AddFiles(benchFiles('x', 0, 500), staleClient)
	engine.Disconnect(staleClient)
	_, _ = direct.Exec(`UPDATE clients SET time_login = NOW() - INTERVAL 48 HOUR WHERE id = ?`, staleClient.StoreID)
	_, _ = direct.Exec(`UPDATE sources SET time_offer = NOW() - INTERVAL 48 HOUR WHERE id_client = ?`, staleClient.StoreID)
	_, _ = direct.Exec(`UPDATE files SET time_offer = NOW() - INTERVAL 48 HOUR WHERE id IN (SELECT id_file FROM sources WHERE id_client = ?)`, staleClient.StoreID)

	// Re-enable simulated cross-DC RTT.
	proxy.setRTT(rtt)

	// 1. AddFiles: 200 new vs 200 existing files (tests SELECT-before-INSERT IGNORE).
	newOffer := benchFiles('n', 0, 200)
	b0 := proxy.snapshot()
	t0 := time.Now()
	engine.AddFiles(newOffer, c1)
	logP3(t, "MySQL AddFiles(200 new)", b0, proxy.snapshot(), time.Since(t0))

	b0 = proxy.snapshot()
	t0 = time.Now()
	engine.AddFiles(seedFiles, c1)
	logP3(t, "MySQL AddFiles(200 existing)", b0, proxy.snapshot(), time.Since(t0))

	// 2. UpdateClient & Disconnect on 0-file client vs 200-file client.
	b0 = proxy.snapshot()
	t0 = time.Now()
	_ = engine.UpdateClient(zeroClient.ID, zeroClient.Port, zeroClient)
	logP3(t, "MySQL UpdateClient(0 files)", b0, proxy.snapshot(), time.Since(t0))

	b0 = proxy.snapshot()
	t0 = time.Now()
	engine.Disconnect(zeroClient)
	logP3(t, "MySQL Disconnect(0 files)", b0, proxy.snapshot(), time.Since(t0))

	b0 = proxy.snapshot()
	t0 = time.Now()
	engine.Disconnect(sharerClient)
	logP3(t, "MySQL Disconnect(200 files)", b0, proxy.snapshot(), time.Since(t0))

	// 3. CleanupStale (500 stale files, keepZero=false).
	b0 = proxy.snapshot()
	t0 = time.Now()
	res, err := engine.CleanupStale(24*time.Hour, storage.CleanupOptions{KeepZeroSourceFiles: false, BatchSize: 200})
	if err != nil {
		t.Fatal(err)
	}
	logP3(t, fmt.Sprintf("MySQL CleanupStale(500,c=%d,f=%d)", res.Clients, res.Files), b0, proxy.snapshot(), time.Since(t0))

	// 4. eD2K UDP OP_GLOBGETSOURCES (35 distinct hashes in 1 datagram).
	rt := ed2k.NewServerRuntime(ed2k.TCPRuntimeConfig{
		Address:           "127.0.0.1",
		Port:              4661,
		Hash:              []byte("1111111111111111"),
		AllowLowIDs:       true,
		ConnectionTimeout: 100 * time.Millisecond,
		CounterCacheTTL:   20 * time.Millisecond,
	}, ed2k.UDPRuntimeConfig{GetSources: true, GetFiles: true}, engine)
	udpHandler := rt.UDPHandler(false)
	remote := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 4672}

	hashes35 := make([][]byte, 35)
	for i := range 35 {
		hashes35[i] = seedFiles[i].Hash
	}
	pkt35 := buildGlobGetSourcesPacket(hashes35)
	replyConn := &noopUDPConn{}
	b0 = proxy.snapshot()
	t0 = time.Now()
	udpHandler(pkt35, remote, replyConn)
	logP3(t, fmt.Sprintf("eD2K UDP GlobGetSources(35h,rep=%d)", replyConn.count()), b0, proxy.snapshot(), time.Since(t0))

	// 5. eD2K Hot-File GetSources (40 calls, 8 concurrent on same hot hash).
	hotPkt := buildGlobGetSourcesPacket([][]byte{seedFiles[0].Hash})
	b0 = proxy.snapshot()
	t0 = time.Now()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				udpHandler(hotPkt, remote, &noopUDPConn{})
			}
		}()
	}
	wg.Wait()
	logP3(t, "eD2K Hot-File GetSources(40x/8w)", b0, proxy.snapshot(), time.Since(t0))

	// 6. eD2K TCP Login + Disconnect (5 sessions).
	b0 = proxy.snapshot()
	t0 = time.Now()
	for i := range 5 {
		runOneTCPLoginAndDisconnect(t, rt, benchHash('L', i))
	}
	logP3(t, "eD2K TCP Login+Disconnect(5x)", b0, proxy.snapshot(), time.Since(t0))

	// 7. eD2K counterCache stale refresh (warm, wait for TTL, then 16 concurrent UDP status reqs).
	statPkt := buildGlobServStatReqPacket()
	udpHandler(statPkt, remote, &noopUDPConn{})
	time.Sleep(35 * time.Millisecond)
	b0 = proxy.snapshot()
	t0 = time.Now()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			udpHandler(statPkt, remote, &noopUDPConn{})
		}()
	}
	wg.Wait()
	logP3(t, "eD2K counterCache stale burst(16w)", b0, proxy.snapshot(), time.Since(t0))

	// 8. eD3K KadRequest Store (64 keyword files on 1 target).
	now := time.Now().Truncate(time.Second)
	idx := index.New(index.Config{
		Store:             engine,
		RequestsPerMinute: 10000,
		Now:               func() time.Time { return now },
	})
	req64, peer, _, _ := buildEd3kKeywordStoreReq(t, 64, "benchword", now)
	b0 = proxy.snapshot()
	t0 = time.Now()
	ans, kadErr, err := idx.Handle(context.Background(), req64, peer)
	if err != nil || kadErr != nil {
		t.Fatalf("ed3k store: ans=%v kadErr=%v err=%v", ans, kadErr, err)
	}
	logP3(t, "MySQL eD3K Kad Store(64 keywords)", b0, proxy.snapshot(), time.Since(t0))

	// 9. eD3K KeepEd3kSources across 50 live conns (seed at RTT=0, then measure).
	proxy.setRTT(0)
	conns := make([]string, 50)
	for i := range 50 {
		conns[i] = fmt.Sprintf("keep-conn-%02d", i)
		var tgt [16]byte
		tgt[0] = byte(i + 1)
		var nid [16]byte
		nid[0] = byte(i + 1)
		_, _ = engine.StoreEd3kSource(context.Background(), storage.Ed3kSource{
			Target:      tgt,
			NodeID:      nid,
			Peer:        []byte{1, 2, 3, 4},
			Host:        fmt.Sprintf("10.0.0.%d", i+1),
			Site:        fmt.Sprintf("10.0.%d.0/24", i+1),
			KeptBy:      conns[i],
			LifetimeEnd: now.Add(5 * time.Hour),
		}, storage.Ed3kLimits{}, now)
	}
	proxy.setRTT(rtt)
	b0 = proxy.snapshot()
	t0 = time.Now()
	until := now.Add(6 * time.Hour)
	if batcher, ok := any(engine).(interface {
		KeepEd3kSourcesBatch(context.Context, []string, time.Time) error
	}); ok {
		if err := batcher.KeepEd3kSourcesBatch(context.Background(), conns, until); err != nil {
			t.Fatal(err)
		}
	} else {
		for _, cid := range conns {
			if err := engine.KeepEd3kSources(context.Background(), cid, until); err != nil {
				t.Fatal(err)
			}
		}
	}
	logP3(t, "MySQL eD3K KeepSources(50 conns)", b0, proxy.snapshot(), time.Since(t0))

	// 10. eD3K ExpireEd3k + Rekey (25 hours later, triggers 24h rotation across 200 live sources).
	proxy.setRTT(0)
	for i := range 200 {
		var tgt, nid [16]byte
		binary.BigEndian.PutUint32(tgt[:4], uint32(i+1000))
		binary.BigEndian.PutUint32(nid[:4], uint32(i+1000))
		_, _ = engine.StoreEd3kSource(context.Background(), storage.Ed3kSource{
			Target:      tgt,
			NodeID:      nid,
			Peer:        []byte{1, 2, 3, 4},
			Host:        fmt.Sprintf("10.1.%d.%d", i/250, (i%250)+1),
			Site:        fmt.Sprintf("10.1.%d.0/24", i/250),
			LifetimeEnd: now.Add(48 * time.Hour),
		}, storage.Ed3kLimits{}, now)
	}
	proxy.setRTT(rtt)
	b0 = proxy.snapshot()
	t0 = time.Now()
	if _, err := engine.ExpireEd3k(context.Background(), now.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	logP3(t, "MySQL eD3K Expire+Rekey(200 live)", b0, proxy.snapshot(), time.Since(t0))
}

func TestPart3MongoDBRemoteLatency(t *testing.T) {
	rtt := benchRTT(t)
	engine, proxy, _ := connectScriptMongoDB(t, "enode_p3_bench", rtt)
	t.Logf("input: MongoDB localhost:37017 via rttProxy RTT=%s", rtt)

	proxy.setRTT(0)
	c1 := storage.ClientInfo{ID: 0x01010101, IPv4: 0x01010101, Port: 4662, Hash: benchHash('O', 1)}
	var err error
	if c1.StoreID, err = engine.Connect(c1); err != nil {
		t.Fatal(err)
	}
	seedFiles := benchFiles('o', 0, 200)
	engine.AddFiles(seedFiles, c1)

	zeroClient := storage.ClientInfo{ID: 0x02010101, IPv4: 0x02010101, Port: 4662, Hash: benchHash('O', 2)}
	if zeroClient.StoreID, err = engine.Connect(zeroClient); err != nil {
		t.Fatal(err)
	}

	// Seed 20 ed3k publishers sharing the same eD2K hash (distinct targets/roots) for Ed3kBridge N+1 test.
	now := time.Now().Truncate(time.Second)
	var bridgeEd2k [16]byte
	copy(bridgeEd2k[:], benchHash('B', 99))
	for i := range 20 {
		var bridgeRoot [32]byte
		copy(bridgeRoot[:], benchHash('R', 100+i))
		var rootTarget [16]byte
		copy(rootTarget[:], bridgeRoot[:16])
		var pub [32]byte
		pub[0] = byte(i + 1)
		pub[1] = 0x55
		pubID := ident.NodeIDOf(ed25519.PublicKey(pub[:]))
		_, err := engine.StoreEd3kKeyword(context.Background(), storage.Ed3kKeyword{
			Target:      token.KeywordTarget(0, fmt.Sprintf("bridgeword%d", i)),
			Root:        bridgeRoot,
			PubKey:      pub,
			PublisherID: pubID,
			Signed:      []byte(fmt.Sprintf("signed-payload-%d", i)),
			Words:       []string{fmt.Sprintf("bridgeword%d", i)},
			ED2K:        bridgeEd2k[:],
			Host:        fmt.Sprintf("198.51.100.%d", i+1),
			Site:        fmt.Sprintf("198.51.100.%d/24", i+1),
			StoredAt:    now,
			Expires:     now.Add(24 * time.Hour),
		}, storage.Ed3kLimits{}, now, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = engine.StoreEd3kSource(context.Background(), storage.Ed3kSource{
			Target:      rootTarget,
			NodeID:      pubID,
			Peer:        []byte{1, 2, 3, 4},
			EP4:         netip.MustParseAddrPort(fmt.Sprintf("198.51.100.%d:4662", i+1)),
			ED2K:        true,
			Host:        fmt.Sprintf("198.51.100.%d", i+1),
			Site:        fmt.Sprintf("198.51.100.%d/24", i+1),
			LifetimeEnd: now.Add(5 * time.Hour),
		}, storage.Ed3kLimits{}, now)
		if err != nil {
			t.Fatal(err)
		}
	}

	proxy.setRTT(rtt)

	// 1. AddFiles 200 new & 200 existing.
	b0 := proxy.snapshot()
	t0 := time.Now()
	engine.AddFiles(benchFiles('q', 0, 200), c1)
	logP3(t, "Mongo AddFiles(200 new)", b0, proxy.snapshot(), time.Since(t0))

	b0 = proxy.snapshot()
	t0 = time.Now()
	engine.AddFiles(seedFiles, c1)
	logP3(t, "Mongo AddFiles(200 existing)", b0, proxy.snapshot(), time.Since(t0))

	// 2. UpdateClient & Disconnect on 0-file client.
	b0 = proxy.snapshot()
	t0 = time.Now()
	_ = engine.UpdateClient(zeroClient.ID, zeroClient.Port, zeroClient)
	logP3(t, "Mongo UpdateClient(0 files)", b0, proxy.snapshot(), time.Since(t0))

	b0 = proxy.snapshot()
	t0 = time.Now()
	engine.Disconnect(zeroClient)
	logP3(t, "Mongo Disconnect(0 files)", b0, proxy.snapshot(), time.Since(t0))

	// 3. eD2K UDP OP_GLOBGETSOURCES (35 distinct hashes).
	rt := ed2k.NewServerRuntime(ed2k.TCPRuntimeConfig{
		Address: "127.0.0.1", Port: 4661, Hash: []byte("1111111111111111"), AllowLowIDs: true,
	}, ed2k.UDPRuntimeConfig{GetSources: true, GetFiles: true}, engine)
	udpHandler := rt.UDPHandler(false)
	remote := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 10), Port: 4672}
	hashes35 := make([][]byte, 35)
	for i := range 35 {
		hashes35[i] = seedFiles[i].Hash
	}
	replyConn := &noopUDPConn{}
	b0 = proxy.snapshot()
	t0 = time.Now()
	udpHandler(buildGlobGetSourcesPacket(hashes35), remote, replyConn)
	logP3(t, fmt.Sprintf("Mongo eD2K UDP GlobGetSources(35h,r=%d)", replyConn.count()), b0, proxy.snapshot(), time.Since(t0))

	// 4. eD3K KadRequest Store (64 keyword files on 1 target).
	idx := index.New(index.Config{
		Store:             engine,
		RequestsPerMinute: 10000,
		Now:               func() time.Time { return now },
	})
	req64, peer, _, _ := buildEd3kKeywordStoreReq(t, 64, "mongobench", now)
	b0 = proxy.snapshot()
	t0 = time.Now()
	ans, kadErr, err := idx.Handle(context.Background(), req64, peer)
	if err != nil || kadErr != nil {
		t.Fatalf("mongo ed3k store: ans=%v kadErr=%v err=%v", ans, kadErr, err)
	}
	logP3(t, "Mongo eD3K Kad Store(64 keywords)", b0, proxy.snapshot(), time.Since(t0))

	// 5. MongoDB Ed3kBridge with 20 publishers (N+1 FindOne vs $lookup).
	b0 = proxy.snapshot()
	t0 = time.Now()
	bsrcs, err := engine.Ed3kBridge(context.Background(), bridgeEd2k, 20, now)
	if err != nil {
		t.Fatal(err)
	}
	logP3(t, fmt.Sprintf("Mongo eD3K Ed3kBridge(20 pub,got=%d)", len(bsrcs)), b0, proxy.snapshot(), time.Since(t0))

	// 6. Accounts CreateAccount x 20 (tests Mongo sequence block allocation 64).
	b0 = proxy.snapshot()
	t0 = time.Now()
	for i := range 20 {
		if err := engine.CreateAccount(context.Background(), &storage.Account{
			Username:     fmt.Sprintf("benchuser%03d", i),
			Email:        fmt.Sprintf("benchuser%03d@example.com", i),
			PasswordHash: "hash",
			CreatedAt:    now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	logP3(t, "Mongo Accounts CreateAccount(20x)", b0, proxy.snapshot(), time.Since(t0))
}

func TestPart3ManticoreRemoteLatency(t *testing.T) {
	rtt := benchRTT(t)
	dbEngine, dbProxy, _ := connectScriptMariaDB(t, "enode_p3_manticore", 0)

	// Seed 20 clients x 200 files = 4000 source rows in MariaDB at RTT=0 before reconcile.
	clients := make([]storage.ClientInfo, 50)
	words := []string{"alpha", "bravo", "charlie", "delta", "echo"}
	for i := range 50 {
		clients[i] = storage.ClientInfo{
			ID: uint32(0x0a010000 + i + 1), IPv4: uint32(0x0a010000 + i + 1),
			Port: 4662, Hash: benchHash('T', i),
		}
		var err error
		if clients[i].StoreID, err = dbEngine.Connect(clients[i]); err != nil {
			t.Fatal(err)
		}
		if i < 20 {
			files := namedFiles(byte('a'+i), 0, 200, words[i%len(words)])
			dbEngine.AddFiles(files, clients[i])
		}
	}

	// Enable 15ms RTT on BOTH MariaDB and Manticore (8 max conns for Manticore).
	dbProxy.setRTT(rtt)
	m, mcProxy := connectScriptManticore(t, dbEngine, "enode_p3_sources", rtt)
	t.Logf("input: Manticore localhost:19306 (8 max conns) + MariaDB localhost:13306, both RTT=%s", rtt)

	// 1. Reconcile 4000 source rows across 15ms DB + 15ms Manticore.
	bDB := dbProxy.snapshot()
	bMC := mcProxy.snapshot()
	t0 := time.Now()
	if err := m.Init(); err != nil {
		t.Fatalf("manticore init: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	deadline := time.Now().Add(60 * time.Second)
	for !m.Status().Ready {
		if time.Now().After(deadline) {
			t.Fatalf("manticore reconcile did not become ready in time")
		}
		time.Sleep(20 * time.Millisecond)
	}
	elapsed := time.Since(t0)
	logP3(t, "Manticore Reconcile(4000) [DB side]", bDB, dbProxy.snapshot(), elapsed)
	logP3(t, "Manticore Reconcile(4000) [MC side]", bMC, mcProxy.snapshot(), elapsed)

	// 2. Manticore Status() (SELECT COUNT(*) vs SHOW TABLE STATUS).
	bMC = mcProxy.snapshot()
	t0 = time.Now()
	st := m.Status()
	logP3(t, fmt.Sprintf("Manticore Status(docs=%d)", st.Documents), bMC, mcProxy.snapshot(), time.Since(t0))

	// 3. Top-level split OR search (4 distinct branches with attribute filters so searchTree splits).
	branch := func(word string, minSize uint64) *storage.SearchExpr {
		return &storage.SearchExpr{
			Kind:  storage.SearchAnd,
			Left:  &storage.SearchExpr{Kind: storage.SearchText, Text: word},
			Right: &storage.SearchExpr{Kind: storage.SearchUInt32, TagType: 0x02000101, ValueUint: minSize},
		}
	}
	orExpr := &storage.SearchExpr{
		Kind: storage.SearchOr,
		Left: &storage.SearchExpr{
			Kind:  storage.SearchOr,
			Left:  branch("alpha", 100),
			Right: branch("bravo", 200),
		},
		Right: &storage.SearchExpr{
			Kind:  storage.SearchOr,
			Left:  branch("charlie", 300),
			Right: branch("delta", 400),
		},
	}
	bMC = mcProxy.snapshot()
	t0 = time.Now()
	hits := m.FindBySearch(orExpr)
	logP3(t, fmt.Sprintf("Manticore 4-way split OR(hits=%d)", len(hits)), bMC, mcProxy.snapshot(), time.Since(t0))

	// 4. Burst of 50 Disconnects + interleaved AddFiles (tests coalesced client_key IN (...)).
	// Set DB RTT=0 temporarily so we isolate Manticore writer queue & RTTs cleanly.
	dbProxy.setRTT(0)
	bMC = mcProxy.snapshot()
	t0 = time.Now()
	for i := range 50 {
		m.Disconnect(clients[i])
		if i%10 == 0 {
			m.AddFiles(benchFiles('z', i*10, 10), clients[0])
		}
	}
	// Wait until Manticore writer drains (queue empty + all updates landed).
	// Calling Status() or waiting slightly until Manticore RTT count stops growing for 350ms.
	lastRT := mcProxy.snapshot().roundTrips
	idleSince := time.Now()
	for time.Since(idleSince) < 400*time.Millisecond && time.Since(t0) < 15*time.Second {
		time.Sleep(25 * time.Millisecond)
		cur := mcProxy.snapshot().roundTrips
		if cur != lastRT {
			lastRT = cur
			idleSince = time.Now()
		}
	}
	drainElapsed := time.Since(t0) - 400*time.Millisecond
	if drainElapsed < 0 {
		drainElapsed = 0
	}
	logP3(t, "Manticore Burst 50 Disconnects+Offers", bMC, mcProxy.snapshot(), drainElapsed)

	// 5. Manticore Ed3k StoreEd3kKeyword x 32 + SearchEd3kKeywords x 10.
	dbProxy.setRTT(rtt)
	if err := m.InitEd3k(context.Background()); err != nil {
		t.Fatalf("manticore init ed3k: %v", err)
	}
	now := time.Now().Truncate(time.Second)
	target := token.KeywordTarget(0, "mced3k")
	bMC = mcProxy.snapshot()
	bDB = dbProxy.snapshot()
	t0 = time.Now()
	for i := range 32 {
		var root, pub [32]byte
		binary.BigEndian.PutUint64(root[24:], uint64(i+1))
		pub[0] = byte(i + 1)
		_, err := m.StoreEd3kKeyword(context.Background(), storage.Ed3kKeyword{
			Target:      target,
			Root:        root,
			PubKey:      pub,
			PublisherID: ident.NodeIDOf(ed25519.PublicKey(pub[:])),
			Signed:      []byte(fmt.Sprintf("signed-payload-%d", i)),
			Words:       []string{"mced3k", "video"},
			Host:        fmt.Sprintf("198.51.100.%d", i+1),
			Site:        fmt.Sprintf("198.51.100.%d/24", i+1),
			StoredAt:    now,
			Expires:     now.Add(24 * time.Hour),
		}, storage.Ed3kLimits{}, now, nil)
		if err != nil {
			t.Fatal(err)
		}
	}
	elapsed = time.Since(t0)
	logP3(t, "Manticore eD3K Store(32 kw) [MC side]", bMC, mcProxy.snapshot(), elapsed)
	logP3(t, "Manticore eD3K Store(32 kw) [DB side]", bDB, dbProxy.snapshot(), elapsed)

	// Wait for mirror readiness if async, then measure 10 keyword searches.
	waitDeadline := time.Now().Add(10 * time.Second)
	for !m.Ed3kMirrorReady() && time.Now().Before(waitDeadline) {
		time.Sleep(25 * time.Millisecond)
	}
	bMC = mcProxy.snapshot()
	bDB = dbProxy.snapshot()
	t0 = time.Now()
	for range 10 {
		if _, err := m.SearchEd3kKeywords(context.Background(), target, storage.Ed3kQuery{All: []string{"mced3k"}}, 0, 20, now); err != nil {
			t.Fatal(err)
		}
	}
	elapsed = time.Since(t0)
	logP3(t, "Manticore eD3K Search(10x) [MC side]", bMC, mcProxy.snapshot(), elapsed)
	logP3(t, "Manticore eD3K Search(10x) [DB side]", bDB, dbProxy.snapshot(), elapsed)
}

var _ = io.EOF
var _ = bson.M{}
