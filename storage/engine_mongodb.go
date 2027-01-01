package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"enode/logging"
)

var (
	ErrMongoConfigInvalid  = errors.New("mongodb config is invalid")
	ErrMongoNotInitialized = errors.New("mongodb engine is not initialized")
)

type MongoConfig struct {
	URI      string
	Database string
	Timeout  time.Duration
	// MinPoolSize keeps warm connections open to remote MongoDB hosts. Zero defaults to 4.
	MinPoolSize uint64
	// MaxConnIdleTime closes idle connections before NAT/firewall idle timeouts. Zero defaults to 2m.
	MaxConnIdleTime time.Duration
	// SkipFullTextIndex omits/drops sources.name_text when Manticore serves all searches
	// (fallbackToEngine: false), saving WiredTiger RAM and offer write overhead.
	SkipFullTextIndex bool
	// Guard bounds the waiting operations and refuses work while the database is
	// unreachable; see GuardConfig. Timeout is the deadline of one operation.
	Guard GuardConfig
	// KeepOnline skips Init's reset of the previous run's online flags; see
	// Config.KeepOnline.
	KeepOnline bool
	// DeferMigrations leaves Init's index pass (creates and obsolete drops) to
	// RunDeferredMigrations; see Config.DeferMigrations.
	DeferMigrations bool
}

type MongoDBEngine struct {
	cfg       MongoConfig
	guard     *dbGuard
	client    *mongo.Client
	db        *mongo.Database
	serversMu sync.RWMutex
	servers   []Server

	// offered counts, per user hash of a connected session, the files it sources
	// now: what OfferedCount answers without a round-trip. Connect starts it,
	// addFilesChunk adds what each chunk newly brought online, Disconnect drops it.
	offeredMu sync.Mutex
	offered   map[string]int
	// offerSeq numbers the chunks addFilesChunk writes; see offerMark.
	offerSeq atomic.Int64
	// indexesDeferred is set when Init left the index pass to
	// RunDeferredMigrations (MongoConfig.DeferMigrations).
	indexesDeferred atomic.Bool
	// sessions keeps a Connect from running into the middle of a Disconnect of the
	// same user; see hashGate.
	sessions hashGate
	// ed3kState is the paging secret of the ed3k index store (ed3k_mongodb.go).
	ed3kState mongoEd3k
	// accountSeq pre-allocates uint64 primary key blocks in RAM (accounts_mongodb.go).
	accountSeqMu sync.Mutex
	accountSeq   map[string]mongoSeqRange
}

// offerMark is how addFilesChunk learns which of the sources it just wrote were not
// online for the client before, without reading them first.
//
// Every source the chunk writes gets `$min: {live: token}`. A source the session
// already had online carries an earlier, smaller token and keeps it; one that was
// absent, or offline (Disconnect and Init unset the field), takes this chunk's. The
// counter refresh aggregates these very sources anyway, so it counts the client's
// documents whose live is the token on the way: the files new to the session.
type offerMark struct {
	client []byte
	token  int64
}

func NewMongoDBEngine(cfg MongoConfig) (*MongoDBEngine, error) {
	if cfg.URI == "" || cfg.Database == "" {
		return nil, ErrMongoConfigInvalid
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.MinPoolSize == 0 {
		cfg.MinPoolSize = 4
	}
	if cfg.MaxConnIdleTime <= 0 {
		cfg.MaxConnIdleTime = 2 * time.Minute
	}
	m := &MongoDBEngine{cfg: cfg, offered: map[string]int{}, guard: newDBGuard("mongodb", cfg.Guard, mongoOutage)}
	// From the clock, so a token is larger than any an earlier run left behind.
	m.offerSeq.Store(time.Now().UnixNano())
	return m, nil
}

func (m *MongoDBEngine) ensureDB() error {
	if m.db == nil {
		return ErrMongoNotInitialized
	}
	return nil
}

func (m *MongoDBEngine) Init() error {
	// Set compression, pool warm-up, and timeout defaults before ApplyURI so any
	// explicit query parameters in the operator's URI still win.
	clientOpts := options.Client().
		SetCompressors([]string{"zstd", "snappy", "zlib"}).
		SetMinPoolSize(m.cfg.MinPoolSize).
		SetMaxConnIdleTime(m.cfg.MaxConnIdleTime).
		SetConnectTimeout(5 * time.Second).
		SetServerSelectionTimeout(m.cfg.Timeout).
		ApplyURI(m.cfg.URI)
	client, err := mongo.Connect(clientOpts)
	if err != nil {
		return err
	}
	// The connect gets the configured deadline to itself: an unreachable database
	// should fail the start quickly. The resets below are bounded by
	// startupResetTimeout instead, because they scale with the collections.
	pingCtx, pingCancel := context.WithTimeout(context.Background(), m.cfg.Timeout)
	err = client.Ping(pingCtx, nil)
	pingCancel()
	if err != nil {
		_ = client.Disconnect(context.Background())
		return fmt.Errorf("mongodb connect failed: %w", err)
	}
	db := client.Database(m.cfg.Database)
	m.client = client
	m.db = db

	// Only the documents a previous run left online: live is set on a source
	// together with online and cleared with it, so the filter loses nothing.
	ctx, cancel := context.WithTimeout(context.Background(), startupResetTimeout)
	defer cancel()
	if !m.cfg.KeepOnline {
		// Timed as Disconnect times them: they were online until now.
		now := time.Now()
		if _, err := db.Collection("clients").UpdateMany(ctx, bson.M{"online": true}, bson.M{"$set": bson.M{"online": false, "time_login": now}}); err != nil {
			logging.Errorf("mongodb reset clients online flag failed: %v", err)
		}
		if _, err := db.Collection("sources").UpdateMany(ctx, bson.M{"online": true},
			bson.M{"$set": bson.M{"online": false, "time_offer": now}, "$unset": bson.M{"live": ""}}); err != nil {
			logging.Errorf("mongodb reset sources online flag failed: %v", err)
		}
	}

	if m.cfg.DeferMigrations {
		// A handover successor: the predecessor still serves from these
		// collections, and an index build would hold up the takeover past its
		// deadline.
		m.indexesDeferred.Store(true)
		logging.Infof("mongodb: the index pass runs once the handover completes")
		return nil
	}
	m.syncIndexes(context.Background())
	return nil
}

// RunDeferredMigrations runs the index pass Init left pending
// (MongoConfig.DeferMigrations).
func (m *MongoDBEngine) RunDeferredMigrations(ctx context.Context) {
	if !m.indexesDeferred.Swap(false) || m.db == nil {
		return
	}
	m.syncIndexes(ctx)
}

func (m *MongoDBEngine) Close() error {
	if m.client == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.Timeout)
	defer cancel()
	return m.client.Disconnect(ctx)
}

func (m *MongoDBEngine) ClientsCount() int {
	n, _ := m.ClientsCountChecked()
	return n
}

func (m *MongoDBEngine) ClientsCountChecked() (int, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return 0, err
	}
	n, err := m.db.Collection("clients").CountDocuments(ctx, bson.M{"online": true})
	done(err)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

// ReleaseOrphans reads the online clients, then disconnects each one held does not
// claim, as its own session's close would.
func (m *MongoDBEngine) ReleaseOrphans(held func(hash []byte) bool) ([][]byte, error) {
	if err := m.ensureDB(); err != nil {
		return nil, err
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil, err
	}
	cur, err := m.db.Collection("clients").Find(ctx, bson.M{"online": true},
		options.Find().SetProjection(bson.M{"hash": 1, "id_ed2k": 1, "port": 1}))
	if err != nil {
		done(err)
		return nil, err
	}
	var docs []struct {
		Hash   []byte `bson:"hash"`
		IDEd2K uint32 `bson:"id_ed2k"`
		Port   uint16 `bson:"port"`
	}
	err = cur.All(ctx, &docs)
	done(err)
	if err != nil {
		return nil, err
	}
	var released [][]byte
	for _, d := range docs {
		if held(d.Hash) {
			continue
		}
		m.Disconnect(ClientInfo{Hash: d.Hash, ID: d.IDEd2K, Port: d.Port})
		released = append(released, d.Hash)
	}
	return released, nil
}

func (m *MongoDBEngine) IsConnected(info ClientInfo) bool {
	if err := m.ensureDB(); err != nil {
		return false
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return false
	}
	n, err := m.db.Collection("clients").CountDocuments(ctx, bson.M{"hash": info.Hash, "online": true})
	done(err)
	return err == nil && n > 0
}

func (m *MongoDBEngine) Connect(info ClientInfo) (uint64, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	defer m.sessions.lock(info.Hash)()
	ctx, done, err := m.opAcquire()
	if err != nil {
		return 0, err
	}
	doc := bson.M{
		"hash":           info.Hash,
		"id_ed2k":        info.ID,
		"ipv4":           info.IPv4,
		"port":           info.Port,
		"crypt_options":  int32(info.CryptOptions),
		"ipv6":           nullableIPv6(info.IPv6),
		"ipv6_reachable": info.IPv6Reachable,
		"online":         true,
		"time_login":     time.Now(),
	}
	_, err = m.db.Collection("clients").UpdateOne(
		ctx,
		bson.M{"hash": info.Hash},
		bson.M{"$set": doc},
		options.UpdateOne().SetUpsert(true),
	)
	done(err)
	if err != nil {
		return 0, err
	}
	// A client's sources outlive its session, offline. None is online at this
	// point, so the new session starts from no files.
	m.offeredMu.Lock()
	if m.offered == nil {
		m.offered = map[string]int{}
	}
	if _, exists := m.offered[string(info.Hash)]; !exists {
		m.offered[string(info.Hash)] = 0
	}
	m.offeredMu.Unlock()
	return uint64(info.ID), nil
}

func (m *MongoDBEngine) Disconnect(info ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	defer m.sessions.lock(info.Hash)()
	// Match on the user hash, not the ed2k ID. An ID is reassigned to a different
	// user once the address is recycled, so an ID-keyed update could flip the
	// wrong client offline and would miss the rows of a client that reconnected
	// on a new address. MySQL uses the stable clients.id for the same reason.
	if len(info.Hash) == 0 {
		logging.Errorf("mongodb disconnect called without a client hash (ed2k=%d)", info.ID)
		return
	}
	m.offeredMu.Lock()
	offered, offeredKnown := m.offered[string(info.Hash)]
	delete(m.offered, string(info.Hash))
	m.offeredMu.Unlock()
	// time_login is refreshed here so it means "last state change", matching
	// MySQL, where the column is declared ON UPDATE CURRENT_TIMESTAMP and so is
	// bumped by this same update. Without it the two engines would expire rows at
	// different ages from the same configured TTL: Mongo would measure from last
	// *login* while MySQL measures from last *disconnect*.
	now := time.Now()
	if ctx, done, err := m.opAcquire(); err != nil {
		logging.Errorf("mongodb disconnect client hash=%x failed: %v", info.Hash, err)
	} else {
		_, err = m.db.Collection("clients").UpdateOne(ctx, bson.M{"hash": info.Hash},
			bson.M{"$set": bson.M{"online": false, "time_login": now}})
		done(err)
		if err != nil {
			logging.Errorf("mongodb disconnect client hash=%x failed: %v", info.Hash, err)
		}
	}
	if offeredKnown && offered == 0 {
		return
	}
	// Filter online: true so historical offline sources are not touched and their
	// time_offer continues aging toward stale cleanup.
	var modifiedSources int64
	if ctx, done, err := m.opAcquire(); err != nil {
		logging.Errorf("mongodb disconnect sources hash=%x failed: %v", info.Hash, err)
	} else {
		res, uerr := m.db.Collection("sources").UpdateMany(ctx, bson.M{"client_hash": info.Hash, "online": true},
			bson.M{"$set": bson.M{"online": false, "time_offer": now}, "$unset": bson.M{"live": ""}})
		done(uerr)
		if uerr != nil {
			logging.Errorf("mongodb disconnect sources hash=%x failed: %v", info.Hash, uerr)
		} else if res != nil {
			modifiedSources = res.ModifiedCount
		}
	}
	// A search result names files.source_id/source_port as one source. Left on a
	// client that is gone, it points at whoever holds that LowID next; clear it on
	// the files this client offered.
	if info.ID == 0 || (offeredKnown && offered == 0 && modifiedSources == 0) {
		return
	}
	if err := m.setResultSource(info.Hash, info.ID, info.Port, 0, 0); err != nil {
		logging.Errorf("mongodb disconnect result source hash=%x failed: %v", info.Hash, err)
	}
}

// setResultSource names newID:newPort as the result source of the files client hash
// offers that name oldID:oldPort. Uses files.source_id_1_source_port_1 first so
// large sharers never scan 100k historical sources or hit the 16 MiB Distinct cap.
// Acquires one guard slot per DB round-trip (never nested).
func (m *MongoDBEngine) setResultSource(hash []byte, oldID uint32, oldPort uint16, newID uint32, newPort uint16) error {
	ctx, done, err := m.opAcquire()
	if err != nil {
		return err
	}
	cur, err := m.db.Collection("files").Find(ctx,
		bson.M{"source_id": oldID, "source_port": oldPort},
		options.Find().SetProjection(bson.M{"_id": 0, "hash": 1}),
	)
	var candDocs []struct {
		Hash []byte `bson:"hash"`
	}
	if err == nil {
		err = cur.All(ctx, &candDocs)
		_ = cur.Close(ctx)
	}
	done(err)
	if err != nil || len(candDocs) == 0 {
		return err
	}
	seen := make(map[[16]byte]struct{}, len(candDocs))
	cands := make([]any, 0, len(candDocs))
	for _, d := range candDocs {
		if len(d.Hash) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], d.Hash)
		if _, dup := seen[hk]; dup {
			continue
		}
		seen[hk] = struct{}{}
		cands = append(cands, d.Hash)
	}
	if len(cands) == 0 {
		return nil
	}
	// Restrict candidate hashes to files this client actually sources, in bounded
	// chunks so neither the filter nor the response can grow unboundedly.
	for _, chunk := range chunkAny(cands, disconnectChunk) {
		sCtx, sDone, err := m.opAcquire()
		if err != nil {
			return err
		}
		ownedRaw, err := m.db.Collection("sources").Distinct(sCtx, "file_hash",
			bson.M{"client_hash": hash, "file_hash": bson.M{"$in": chunk}}).Raw()
		sDone(err)
		if err != nil {
			return err
		}
		values, err := ownedRaw.Values()
		if err != nil || len(values) == 0 {
			if err != nil {
				return err
			}
			continue
		}
		in := make([]any, len(values))
		for i, v := range values {
			in[i] = v
		}
		uCtx, uDone, err := m.opAcquire()
		if err != nil {
			return err
		}
		_, err = m.db.Collection("files").UpdateMany(uCtx,
			bson.M{"hash": bson.M{"$in": in}, "source_id": oldID, "source_port": oldPort},
			bson.M{"$set": bson.M{"source_id": newID, "source_port": newPort}})
		uDone(err)
		if err != nil {
			return err
		}
	}
	return nil
}

// UpdateClient rewrites the client document's id_ed2k and port; sources look it up
// by hash. A file naming oldID:oldPort as its result source gets the new address.
func (m *MongoDBEngine) UpdateClient(oldID uint32, oldPort uint16, info ClientInfo) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	if len(info.Hash) == 0 {
		return nil
	}
	defer m.sessions.lock(info.Hash)()
	ctx, done, err := m.opAcquire()
	if err != nil {
		return err
	}
	_, err = m.db.Collection("clients").UpdateOne(ctx, bson.M{"hash": info.Hash},
		bson.M{"$set": bson.M{"id_ed2k": info.ID, "port": info.Port}})
	done(err)
	if err != nil {
		return err
	}
	if oldID == 0 {
		return nil
	}
	m.offeredMu.Lock()
	offered, offeredKnown := m.offered[string(info.Hash)]
	m.offeredMu.Unlock()
	if offeredKnown && offered == 0 {
		return nil
	}
	return m.setResultSource(info.Hash, oldID, oldPort, info.ID, info.Port)
}

// UpdateClientIPv6 rewrites the client document's ipv6 and ipv6_reachable; sources
// look them up by hash.
func (m *MongoDBEngine) UpdateClientIPv6(info ClientInfo) error {
	if err := m.ensureDB(); err != nil {
		return err
	}
	if len(info.Hash) == 0 {
		return nil
	}
	defer m.sessions.lock(info.Hash)()
	ctx, done, err := m.opAcquire()
	if err != nil {
		return err
	}
	_, err = m.db.Collection("clients").UpdateOne(ctx, bson.M{"hash": info.Hash},
		bson.M{"$set": bson.M{"ipv6": nullableIPv6(info.IPv6), "ipv6_reachable": info.IPv6Reachable}})
	done(err)
	return err
}

// OfferedCount answers from the count Connect, addFilesChunk and Disconnect keep.
func (m *MongoDBEngine) OfferedCount(info ClientInfo) int {
	m.offeredMu.Lock()
	defer m.offeredMu.Unlock()
	return m.offered[string(info.Hash)]
}

// HasOffered is one indexed query per offerBatchSize files. A query that fails
// reports its files as not offered, so they are held to the soft limit like new
// ones rather than let past it.
func (m *MongoDBEngine) HasOffered(info ClientInfo, files []File) []bool {
	out := make([]bool, len(files))
	if err := m.ensureDB(); err != nil {
		return out
	}
	for start := 0; start < len(files); start += offerBatchSize {
		chunk := files[start:min(start+offerBatchSize, len(files))]
		hashes := make([]any, len(chunk))
		for i, f := range chunk {
			hashes[i] = f.Hash
		}
		online, err := m.onlineSources(info.Hash, hashes)
		if err != nil {
			logging.Errorf("mongodb offered lookup client=%x of %d file(s) failed: %v", info.Hash, len(chunk), err)
			continue
		}
		for i, f := range chunk {
			_, out[start+i] = online[offerKey{hash: string(f.Hash), size: f.Size}]
		}
	}
	return out
}

func (m *MongoDBEngine) FilesCount() int {
	if err := m.ensureDB(); err != nil {
		return 0
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return 0
	}
	n, err := m.db.Collection("files").CountDocuments(ctx, bson.M{})
	done(err)
	if err != nil {
		return 0
	}
	return int(n)
}

// FilesCountEstimate reads the collection's metadata count rather than scanning
// it, which CountDocuments with an empty filter does.
func (m *MongoDBEngine) FilesCountEstimate() int {
	n, _ := m.FilesCountEstimateChecked()
	return n
}

func (m *MongoDBEngine) FilesCountEstimateChecked() (int, error) {
	if err := m.ensureDB(); err != nil {
		return 0, err
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return 0, err
	}
	n, err := m.db.Collection("files").EstimatedDocumentCount(ctx)
	done(err)
	if err != nil {
		return 0, err
	}
	return int(n), nil
}

func (m *MongoDBEngine) AddFile(file File, clientInfo ClientInfo) {
	m.AddFiles([]File{file}, clientInfo)
}

// AddFiles writes one client's offer as four round-trips per offerBatchSize chunk —
// a files bulk upsert, a sources bulk upsert, one aggregate and one counter bulk
// update — however many files the chunk holds. It used to be those four per file,
// once per record of every OP_OFFERFILES.
//
// Failure isolation is the same as when each file was its own set of calls. The
// bulks are unordered, so a document the server rejects fails alone and the rest
// are written; as before, a file whose upsert failed gets no source, and a source
// that failed does not move the counters. A failure that takes out a whole
// operation instead — a timeout, or a value the driver cannot encode, such as a
// size past int64 — retries that chunk file by file, as the MySQL engine does.
func (m *MongoDBEngine) AddFiles(files []File, clientInfo ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	// Normalized even though MongoDB is schemaless: otherwise the two engines
	// store different type/ext values for the same offer, and a search that hits
	// on MySQL misses on MongoDB.
	m.addPreparedFiles(prepareOfferBatch(files), clientInfo)
}

func (m *MongoDBEngine) addPreparedFiles(batch []File, clientInfo ClientInfo) {
	if err := m.ensureDB(); err != nil {
		return
	}
	for start := 0; start < len(batch); start += offerBatchSize {
		chunk := batch[start:min(start+offerBatchSize, len(batch))]
		err := m.addFilesChunk(chunk, clientInfo)
		if err == nil {
			continue
		}
		if len(chunk) > 1 && isDataFallbackError(err, mongoOutage) {
			logging.Warnf("mongodb add files batch of %d client=%x failed, retrying one by one: %v",
				len(chunk), clientInfo.Hash, err)
			for _, file := range chunk {
				if err := m.addFilesChunk([]File{file}, clientInfo); err != nil {
					logMongoAddFileError(file, clientInfo, err)
					if !isDataFallbackError(err, mongoOutage) {
						return
					}
				}
			}
			continue
		}
		logMongoAddFileError(chunk[0], clientInfo, err)
		if !isDataFallbackError(err, mongoOutage) {
			return
		}
	}
}

func (m *MongoDBEngine) GetSources(fileHash []byte, fileSize uint64) []Source {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	sources, qerr := m.getSourcesByFile(ctx, fileHash, fileSize)
	done(qerr)
	return sources
}

func (m *MongoDBEngine) GetSourcesByHash(fileHash []byte) []Source {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	sources, qerr := m.lookupSources(ctx, bson.M{"file_hash": fileHash, "online": true})
	done(qerr)
	return sources
}

func (m *MongoDBEngine) GetSourcesBatch(keys []SourceLookupKey) map[SourceLookupKey][]Source {
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		if srcs := m.GetSources(keys[0].Hash[:], keys[0].Size); len(srcs) > 0 {
			return map[SourceLookupKey][]Source{keys[0]: srcs}
		}
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	orTerms := make([]bson.M, 0, len(keys))
	seen := make(map[SourceLookupKey]struct{}, len(keys))
	for _, k := range keys {
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		h := make([]byte, 16)
		copy(h, k.Hash[:])
		orTerms = append(orTerms, bson.M{"file_hash": h, "file_size": clampInt64(k.Size), "online": true})
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"$or": orTerms}}},
		{{Key: "$group", Value: bson.M{
			"_id": bson.M{"hash": "$file_hash", "size": "$file_size"},
			"client_hashes": bson.M{"$topN": bson.M{
				"n":      sourceCandidates,
				"sortBy": bson.M{"time_offer": -1},
				"output": "$client_hash",
			}},
		}}},
		mongoBatchClientLookup(),
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(int32(len(orTerms)+1)))
	if err != nil {
		done(err)
		logging.Errorf("mongodb get sources batch n=%d failed: %v", len(keys), err)
		return nil
	}
	var rows []struct {
		ID struct {
			Hash []byte `bson:"hash"`
			Size uint64 `bson:"size"`
		} `bson:"_id"`
		Clients []struct {
			ID            uint32 `bson:"id_ed2k"`
			Port          uint16 `bson:"port"`
			Hash          []byte `bson:"hash"`
			CryptOptions  uint8  `bson:"crypt_options"`
			IPv6          []byte `bson:"ipv6"`
			IPv6Reachable bool   `bson:"ipv6_reachable"`
		} `bson:"clients"`
	}
	err = cur.All(ctx, &rows)
	_ = cur.Close(ctx)
	done(err)
	if err != nil {
		logging.Errorf("mongodb get sources batch decode failed: %v", err)
		return nil
	}
	out := make(map[SourceLookupKey][]Source, len(rows))
	for _, r := range rows {
		if len(r.ID.Hash) != 16 || len(r.Clients) == 0 {
			continue
		}
		var k SourceLookupKey
		copy(k.Hash[:], r.ID.Hash)
		k.Size = r.ID.Size
		if _, ok := seen[k]; !ok {
			continue
		}
		srcs := make([]Source, 0, min(len(r.Clients), MaxWireSources))
		for _, c := range r.Clients {
			if len(srcs) >= MaxWireSources {
				break
			}
			srcs = append(srcs, Source{
				ID:            c.ID,
				Port:          c.Port,
				UserHash:      c.Hash,
				CryptOptions:  c.CryptOptions,
				IPv6:          c.IPv6,
				IPv6Reachable: c.IPv6Reachable,
			})
		}
		if len(srcs) > 0 {
			out[k] = srcs
		}
	}
	return out
}

func (m *MongoDBEngine) GetSourcesByHashes(hashes [][]byte) map[[16]byte][]Source {
	if len(hashes) == 0 {
		return nil
	}
	if len(hashes) == 1 {
		if len(hashes[0]) != 16 {
			return nil
		}
		var hk [16]byte
		copy(hk[:], hashes[0])
		if srcs := m.GetSourcesByHash(hashes[0]); len(srcs) > 0 {
			return map[[16]byte][]Source{hk: srcs}
		}
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	seen := make(map[[16]byte]struct{}, len(hashes))
	in := make([]any, 0, len(hashes))
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], h)
		if _, dup := seen[hk]; dup {
			continue
		}
		seen[hk] = struct{}{}
		in = append(in, h)
	}
	if len(in) == 0 {
		return nil
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"file_hash": bson.M{"$in": in}, "online": true}}},
		{{Key: "$group", Value: bson.M{
			"_id": "$file_hash",
			"client_hashes": bson.M{"$topN": bson.M{
				"n":      sourceCandidates,
				"sortBy": bson.M{"time_offer": -1},
				"output": "$client_hash",
			}},
		}}},
		mongoBatchClientLookup(),
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(int32(len(in)+1)))
	if err != nil {
		done(err)
		logging.Errorf("mongodb get sources by hashes n=%d failed: %v", len(in), err)
		return nil
	}
	var rows []struct {
		Hash    []byte `bson:"_id"`
		Clients []struct {
			ID            uint32 `bson:"id_ed2k"`
			Port          uint16 `bson:"port"`
			Hash          []byte `bson:"hash"`
			CryptOptions  uint8  `bson:"crypt_options"`
			IPv6          []byte `bson:"ipv6"`
			IPv6Reachable bool   `bson:"ipv6_reachable"`
		} `bson:"clients"`
	}
	err = cur.All(ctx, &rows)
	_ = cur.Close(ctx)
	done(err)
	if err != nil {
		logging.Errorf("mongodb get sources by hashes decode failed: %v", err)
		return nil
	}
	out := make(map[[16]byte][]Source, len(rows))
	for _, r := range rows {
		if len(r.Hash) != 16 || len(r.Clients) == 0 {
			continue
		}
		var hk [16]byte
		copy(hk[:], r.Hash)
		srcs := make([]Source, 0, min(len(r.Clients), MaxWireSources))
		for _, c := range r.Clients {
			if len(srcs) >= MaxWireSources {
				break
			}
			srcs = append(srcs, Source{
				ID:            c.ID,
				Port:          c.Port,
				UserHash:      c.Hash,
				CryptOptions:  c.CryptOptions,
				IPv6:          c.IPv6,
				IPv6Reachable: c.IPv6Reachable,
			})
		}
		if len(srcs) > 0 {
			out[hk] = srcs
		}
	}
	return out
}

func (m *MongoDBEngine) getSourcesByFile(ctx context.Context, fileHash []byte, fileSize uint64) ([]Source, error) {
	return m.lookupSources(ctx, bson.M{"file_hash": fileHash, "file_size": clampInt64(fileSize), "online": true})
}

func (m *MongoDBEngine) SharedFiles(hashes [][]byte) []File {
	if len(hashes) == 0 {
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	in := make([]any, len(hashes))
	for i, hash := range hashes {
		in[i] = hash
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	// From the sources, as the searches are: an online source is what makes a file
	// shared now, and file_hash leads the {file_hash, file_size} index.
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"file_hash": bson.M{"$in": in}, "online": true}}},
		{{Key: "$group", Value: mongoSearchGroup(false, false)}},
	}
	pipeline = append(pipeline, mongoFileCounterStages()...)
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline)
	if err != nil {
		done(err)
		logging.Errorf("mongodb shared files lookup of %d hash(es) failed: %v", len(hashes), err)
		return nil
	}
	files, cerr := decodeMongoSearchFiles(ctx, cur)
	_ = cur.Close(ctx)
	done(cerr)
	return files
}

// RelatedFiles answers a related search (see storage/related.go) in two
// aggregations over the sources: the online clients sharing a seed, then the files
// those clients share, grouped as a search groups them and weighted by how many of
// the clients share each. The heaviest MaxSearchResults are joined to their files
// documents for the counters.
func (m *MongoDBEngine) RelatedFiles(seeds []FileKey, minClients, maxClients int) []File {
	if len(seeds) == 0 {
		return nil
	}
	if err := m.ensureDB(); err != nil {
		return nil
	}
	maxClients = max(maxClients, minClients, 1)
	or := make([]bson.M, 0, len(seeds))
	seedHashes := make([]any, 0, len(seeds))
	for _, seed := range seeds {
		seedHashes = append(seedHashes, seed.Hash)
		if seed.Size == 0 {
			or = append(or, bson.M{"file_hash": seed.Hash})
			continue
		}
		or = append(or, bson.M{"file_hash": seed.Hash, "file_size": seed.Size})
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"$or": or, "online": true}}},
		{{Key: "$group", Value: bson.M{"_id": "$client_hash"}}},
		{{Key: "$limit", Value: maxClients}},
	})
	if err != nil {
		done(err)
		logging.Errorf("mongodb related search: clients of %d seed(s) failed: %v", len(seeds), err)
		return nil
	}
	var users []any
	for cur.Next(ctx) {
		var doc struct {
			ID []byte `bson:"_id"`
		}
		if err := cur.Decode(&doc); err == nil && doc.ID != nil {
			users = append(users, doc.ID)
		}
	}
	cerr := cur.Err()
	_ = cur.Close(ctx)
	done(cerr)
	if cerr != nil || len(users) < minClients {
		return nil
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return nil
	}
	group := mongoSearchGroup(false, false)
	group["rel"] = bson.M{"$sum": 1}
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"client_hash": bson.M{"$in": users}, "online": true, "file_hash": bson.M{"$nin": seedHashes}}}},
		{{Key: "$group", Value: group}},
		{{Key: "$sort", Value: bson.D{{Key: "rel", Value: -1}}}},
		{{Key: "$limit", Value: MaxSearchResults}},
	}
	pipeline = append(pipeline, mongoFileCounterStages()...)
	pipeline = append(pipeline, bson.D{{Key: "$match", Value: bson.M{"sources": bson.M{"$gt": 0}}}})
	cur, err = m.db.Collection("sources").Aggregate(ctx, pipeline)
	if err != nil {
		done(err)
		logging.Errorf("mongodb related search: files of %d client(s) failed: %v", len(users), err)
		return nil
	}
	var out []relatedFile
	for cur.Next(ctx) {
		var doc mongoSearchDoc
		if err := cur.Decode(&doc); err == nil {
			out = append(out, relatedFile{file: doc.file(), clients: doc.Rel})
		}
	}
	cerr = cur.Err()
	_ = cur.Close(ctx)
	done(cerr)
	return rankRelated(out)
}

// BrowseFiles pages over the files collection by _id, which is a keyset, and joins
// each file to one of its online sources for the name and the media tags. The
// cursor is the last _id read.
func (m *MongoDBEngine) BrowseFiles(cursor []byte, limit int) ([]File, []byte, error) {
	match := bson.M{"sources": bson.M{"$gt": 0}}
	if len(cursor) != 0 {
		var after struct {
			ID bson.RawValue `bson:"id"`
		}
		if err := bson.Unmarshal(cursor, &after); err != nil || after.ID.Type == 0 {
			return nil, nil, ErrBrowseCursor
		}
		match["_id"] = bson.M{"$gt": after.ID}
	}
	if err := m.ensureDB(); err != nil {
		return nil, nil, err
	}
	limit = browseLimit(limit)
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil, nil, err
	}
	var retErr error
	defer func() { done(retErr) }()
	// The limit comes before the join, so a page reads limit files and at most one
	// source each. files.sources counts the sources of clients that have gone too,
	// until the cleanup sweep takes them, so a file without an online source is
	// kept through the join and dropped below: the cursor still has to pass it.
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: match}},
		{{Key: "$sort", Value: bson.D{{Key: "_id", Value: 1}}}},
		{{Key: "$limit", Value: int64(limit)}},
		{{Key: "$lookup", Value: bson.M{
			"from": "sources",
			"let":  bson.M{"h": "$hash", "s": "$size"},
			"pipeline": mongo.Pipeline{
				{{Key: "$match", Value: bson.M{
					"$expr": bson.M{
						"$and": []bson.M{
							{"$eq": []any{"$file_hash", "$$h"}},
							{"$eq": []any{"$file_size", "$$s"}},
							{"$eq": []any{"$online", true}},
						},
					},
				}}},
				{{Key: "$limit", Value: int64(1)}},
			},
			"as": "src",
		}}},
	}
	cur, err := m.db.Collection("files").Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(int32(limit+1)))
	if err != nil {
		retErr = err
		logging.Errorf("mongodb browse files failed: %v", err)
		return nil, nil, err
	}
	defer cur.Close(ctx)
	out := make([]File, 0, min(limit, 256))
	var last bson.RawValue
	read := 0
	for cur.Next(ctx) {
		var doc struct {
			ID        bson.RawValue `bson:"_id"`
			Hash      []byte        `bson:"hash"`
			Size      uint64        `bson:"size"`
			Sources   uint32        `bson:"sources"`
			Completed uint32        `bson:"completed"`
			Src       []struct {
				Name    string `bson:"name"`
				Type    string `bson:"type"`
				Title   string `bson:"title"`
				Artist  string `bson:"artist"`
				Album   string `bson:"album"`
				Runtime uint32 `bson:"length"`
				Bitrate uint32 `bson:"bitrate"`
				Codec   string `bson:"codec"`
			} `bson:"src"`
		}
		if err := cur.Decode(&doc); err != nil {
			retErr = err
			logging.Errorf("mongodb browse files decode failed: %v", err)
			return nil, nil, err
		}
		last, read = doc.ID, read+1
		if len(doc.Src) == 0 {
			continue
		}
		src := doc.Src[0]
		out = append(out, File{
			Hash: doc.Hash, Name: src.Name, Size: doc.Size, Type: src.Type,
			Sources: doc.Sources, Completed: doc.Completed, Title: src.Title, Artist: src.Artist,
			Album: src.Album, Runtime: src.Runtime, Bitrate: src.Bitrate, Codec: src.Codec,
		})
	}
	if err := cur.Err(); err != nil {
		retErr = err
		return nil, nil, err
	}
	if read < limit {
		return out, nil, nil
	}
	next, err := bson.Marshal(bson.D{{Key: "id", Value: last}})
	if err != nil {
		return nil, nil, err
	}
	return out, next, nil
}

// BrowseSources pages over the sources collection by _id, a keyset like
// BrowseFiles', and joins each source to its client for the current port. The
// cursor is the last _id read.
func (m *MongoDBEngine) BrowseSources(cursor []byte, limit int) ([]IndexedSource, []byte, error) {
	match := bson.M{}
	if len(cursor) != 0 {
		var after struct {
			ID bson.RawValue `bson:"id"`
		}
		if err := bson.Unmarshal(cursor, &after); err != nil || after.ID.Type == 0 {
			return nil, nil, ErrBrowseCursor
		}
		match["_id"] = bson.M{"$gt": after.ID}
	}
	if err := m.ensureDB(); err != nil {
		return nil, nil, err
	}
	limit = browseLimit(limit)
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil, nil, err
	}
	out, last, err := m.indexedSources(ctx,
		bson.D{{Key: "$match", Value: match}},
		bson.D{{Key: "$sort", Value: bson.D{{Key: "_id", Value: 1}}}},
		bson.D{{Key: "$limit", Value: int64(limit)}})
	done(err)
	if err != nil {
		logging.Errorf("mongodb browse sources failed: %v", err)
		return nil, nil, err
	}
	if len(out) < limit {
		return out, nil, nil
	}
	next, err := bson.Marshal(bson.D{{Key: "id", Value: last}})
	if err != nil {
		return nil, nil, err
	}
	return out, next, nil
}

func (m *MongoDBEngine) FindByNameContains(term string) []File {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}
	// One aggregate. This was a find of up to 255 sources followed by a files
	// FindOne per distinct file — up to 256 round-trips for one call.
	pipeline := mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"$text": bson.M{"$search": term}}}},
		{{Key: "$addFields", Value: bson.M{"_textScore": bson.M{"$meta": "textScore"}}}},
		{{Key: "$sort", Value: bson.D{{Key: "_textScore", Value: -1}}}},
		{{Key: "$limit", Value: int64(255)}},
		{{Key: "$group", Value: mongoSearchGroup(true, false)}},
		{{Key: "$sort", Value: bson.D{{Key: "score", Value: -1}}}},
	}
	pipeline = append(pipeline, mongoFileCounterStages()...)
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(255+1))
	if err != nil {
		done(err)
		logging.Errorf("mongodb find by name %q failed: %v", term, err)
		return nil
	}
	files, cerr := decodeMongoSearchFiles(ctx, cur)
	_ = cur.Close(ctx)
	done(cerr)
	return files
}

func (m *MongoDBEngine) FindBySearch(expr *SearchExpr) []File {
	if err := m.ensureDB(); err != nil {
		return nil
	}
	if expr == nil {
		return nil
	}
	pipeline, ok := mongoSearchPipeline(expr)
	if !ok {
		return nil
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil
	}

	// The batch holds every result the pipeline can return, so the reply ends the
	// cursor. The server's default first batch is 101 documents, which cost every
	// search with more hits than that a getMore; one more than the limit because a
	// batch the results fill exactly leaves the cursor open (see refreshFileCounters).
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline,
		options.Aggregate().SetAllowDiskUse(true).SetBatchSize(MaxSearchResults+1))
	if err != nil {
		done(err)
		logging.Errorf("mongodb search aggregate failed: %v", err)
		return nil
	}
	files, cerr := decodeMongoSearchFiles(ctx, cur)
	_ = cur.Close(ctx)
	done(cerr)
	return files
}

// mongoSourceConjunctFilter builds an optional pre-$lookup filter on the sources
// collection. It is purely an optimization: the caller always applies the complete
// filter later, so "nothing could be pushed down" must return nil, never an error.
func mongoSourceConjunctFilter(expr *SearchExpr) bson.M {
	if expr == nil {
		return nil
	}
	switch expr.Kind {
	case SearchAnd:
		l := mongoSourceConjunctFilter(expr.Left)
		r := mongoSourceConjunctFilter(expr.Right)
		if l == nil {
			return r
		}
		if r == nil {
			return l
		}
		return bson.M{"$and": []bson.M{l, r}}
	case SearchOr, SearchAndNot:
		// Neither branch is individually required, so nothing is safe to push down.
		return nil
	default:
		f, needsFile := mongoFilter(expr)
		if f == nil || needsFile {
			return nil
		}
		return f
	}
}

// mongoFilter translates a search expression into a match filter. It reports
// whether the filter needs the joined files document.
//
// Text leaves become regexes rather than $text: a regex composes inside $or/$nor,
// works in any pipeline stage, needs no $meta, and matches whole words without
// stemming, as the other engines do. A text leaf on the AND spine also gets a $text
// stage in front, so that the text index narrows the common search (hoistTextLeaf).
func mongoFilter(expr *SearchExpr) (bson.M, bool) {
	f, needsFile, prune := mongoFilterNode(expr)
	if prune {
		return nil, false
	}
	return f, needsFile
}

// mongoMatchNothing is a filter no document satisfies. An empty $in is the
// cheapest way to say so and stays index-friendly. It represents a real but
// unsatisfiable constraint — an all-whitespace text term — which is distinct
// from a pruned node and must not be dropped from an AND.
func mongoMatchNothing() bson.M {
	return bson.M{"_id": bson.M{"$in": bson.A{}}}
}

func isMongoMatchNothing(f bson.M) bool {
	in, ok := f["_id"].(bson.M)
	if !ok {
		return false
	}
	arr, ok := in["$in"].(bson.A)
	return ok && len(arr) == 0
}

// mongoFilterNode mirrors sqlSearch.node: prune reports that the node
// carries no constraint, so it is removed from the tree and its siblings
// survive. Returning nil for both "unsupported" and "matches nothing" is what
// previously let one unrecognised tag discard the whole query.
func mongoFilterNode(expr *SearchExpr) (filter bson.M, needsFile, prune bool) {
	if expr == nil {
		return nil, false, true
	}
	switch expr.Kind {
	case SearchText:
		needle := newTextNeedle(expr.Text)
		if needle == nil {
			return mongoMatchNothing(), false, false
		}
		return mongoWordsFilter("name", needle), false, false
	case SearchString:
		if expr.TagType == searchTypeText {
			return mongoFilterNode(&SearchExpr{Kind: SearchText, Text: expr.ValueString})
		}
		if isCollectionLeaf(expr) {
			return bson.M{"name": bson.M{"$regex": `\.` + collectionExt + `$`, "$options": "i"}}, false, false
		}
		switch expr.TagType {
		case searchTypeFileType:
			return bson.M{"type": NormalizeSearchFileType(expr.ValueString)}, false, false
		case searchTypeExt:
			return bson.M{"ext": strings.ToLower(expr.ValueString)}, false, false
		case searchTypeCodec:
			return bson.M{"codec": bson.M{"$regex": "^" + regexp.QuoteMeta(expr.ValueString) + "$", "$options": "i"}}, false, false
		default:
			if field, ok := mediaStringField(expr.TagType); ok {
				needle := newTextNeedle(expr.ValueString)
				if needle == nil {
					// An empty value constrains nothing.
					return bson.M{field: bson.M{"$regex": ""}}, false, false
				}
				return mongoWordsFilter(field, needle), false, false
			}
			return nil, false, true
		}
	case SearchUInt32, SearchUInt64:
		tag, op, ok := NumericConstraint(expr)
		if !ok {
			return nil, false, true
		}
		field, needsFile, ok := mongoNumericField(tag)
		if !ok {
			return nil, false, true
		}
		return bson.M{field: bson.M{mongoOperators[op]: clampInt64(expr.ValueUint)}}, needsFile, false
	case SearchHash:
		// On the source documents, served by the {file_hash, file_size} index.
		if expr.ValueUint == 0 {
			return bson.M{"file_hash": []byte(expr.ValueString)}, false, false
		}
		return bson.M{"file_hash": []byte(expr.ValueString), "file_size": clampInt64(expr.ValueUint)}, false, false
	case SearchAnd, SearchOr, SearchAndNot:
		l, lNeedsFile, lPrune := mongoFilterNode(expr.Left)
		r, rNeedsFile, rPrune := mongoFilterNode(expr.Right)
		needsFile := lNeedsFile || rNeedsFile

		if expr.Kind == SearchAndNot {
			// Nothing to negate, or NOT(matches-nothing) which is unconstrained:
			// either way keep only the positive side.
			if rPrune || isMongoMatchNothing(r) {
				return l, lNeedsFile, lPrune
			}
			// A bare $nor would match nearly the whole collection.
			if lPrune {
				return nil, false, true
			}
			if isMongoMatchNothing(l) {
				return l, lNeedsFile, false
			}
			return bson.M{"$and": []bson.M{l, {"$nor": []bson.M{r}}}}, needsFile, false
		}

		if lPrune {
			return r, rNeedsFile, rPrune
		}
		if rPrune {
			return l, lNeedsFile, false
		}

		if expr.Kind == SearchOr {
			if isMongoMatchNothing(l) {
				return r, rNeedsFile, false
			}
			if isMongoMatchNothing(r) {
				return l, lNeedsFile, false
			}
			return bson.M{"$or": []bson.M{l, r}}, needsFile, false
		}

		if isMongoMatchNothing(l) || isMongoMatchNothing(r) {
			return mongoMatchNothing(), needsFile, false
		}
		return bson.M{"$and": []bson.M{l, r}}, needsFile, false
	default:
		return nil, false, true
	}
}

// CleanupStale removes offline clients and sources older than maxAge.
//
// Mirrors the MySQL sweep, including the counter recompute: files.sources is
// denormalized here too (built by a $group in AddFile), so deleting source
// documents without refreshing it leaves every affected file overstating its
// source count permanently.
// GuardStatus reports the guard in front of the database. Its outcomes are the
// operations' deadlines: an unreachable MongoDB holds server selection until then.
func (m *MongoDBEngine) GuardStatus() GuardStatus {
	return m.guard.Status()
}

func (m *MongoDBEngine) CleanupStale(maxAge time.Duration, opts CleanupOptions) (CleanupResult, error) {
	var result CleanupResult
	if err := m.ensureDB(); err != nil {
		return result, err
	}
	if maxAge <= 0 {
		return result, fmt.Errorf("cleanup: maxAge must be positive, got %s", maxAge)
	}
	batch := opts.BatchSize
	if batch <= 0 {
		batch = DefaultCleanupBatchSize
	}

	now := time.Now()
	cutoff := now.Add(-maxAge)
	// online = false only: a long-lived session is not stale no matter how long
	// ago it logged in.
	staleClients := bson.M{"online": false, "time_login": bson.M{"$lt": cutoff}}
	staleSources := bson.M{"online": false, "time_offer": bson.M{"$lt": cutoff}, "client_hash": bson.M{"$ne": keptClientHash}}

	// Every operation below takes its own deadline from opContext. The sweep used to
	// share one m.cfg.Timeout across all of them, per-file recount loop included,
	// which made the real limit total round-trips × RTT: about 330 against a
	// database 30 ms away. A busy server's hourly sweep needs more than that, so it
	// aborted after the deletes and before the recount — every hour — leaving
	// files.sources overstating reality, the exact drift the recount exists to stop.

	// The hashes of clients about to go, so their sources can be removed too.
	// Mongo has no foreign keys, so there is no cascade to rely on.
	ctx, done, err := m.opAcquire()
	if err != nil {
		return result, err
	}
	hashes, err := m.staleClientHashes(ctx, staleClients)
	done(err)
	if err != nil {
		return result, err
	}

	// Everything keyed by those hashes goes in chunks of batch. A $in of every stale
	// hash in one command stops working on the first sweep of a large database:
	// MongoDB rejects a command document past 16 MB, about half a million hashes,
	// and a sweep that fails the same way every hour never gets anywhere.
	chunks := chunkAny(hashes, batch)
	var affected []fileKey
	seen := map[offerKey]struct{}{}
	// At least one lookup even with no stale client: stale sources of live clients
	// affect files too, and are matched by the first one.
	for i := 0; i == 0 || i < len(chunks); i++ {
		var chunk []any
		var sources bson.M
		if i < len(chunks) {
			chunk = chunks[i]
		}
		if i == 0 {
			sources = staleSources
		}
		ctx, done, err = m.opAcquire()
		if err != nil {
			return result, err
		}
		keys, err := m.affectedFileKeys(ctx, sources, chunk)
		done(err)
		if err != nil {
			return result, err
		}
		for _, key := range keys {
			k := offerKey{hash: string(key.hash), size: key.size}
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				affected = append(affected, key)
			}
		}
	}

	// Before the deletes: afterwards the last name of a file is gone.
	if opts.retains(maxAge) {
		staleHashes := make(map[string]struct{}, len(hashes))
		for _, h := range hashes {
			staleHashes[string(h.([]byte))] = struct{}{}
		}
		for start := 0; start < len(affected); start += batch {
			chunk := affected[start:min(start+batch, len(affected))]
			if err := m.retainLastSources(chunk, cutoff, staleHashes, opts.retained); err != nil {
				return result, err
			}
		}
	}

	for _, chunk := range chunks {
		// online: false, like staleClients below: a client that reconnected since its
		// hash was read has marked its sources online again, and they stay.
		ctx, done, err = m.opAcquire()
		if err != nil {
			return result, err
		}
		res, err := m.db.Collection("sources").DeleteMany(ctx, bson.M{"client_hash": bson.M{"$in": chunk}, "online": false})
		done(err)
		if err != nil {
			return result, err
		}
		result.Sources += int(res.DeletedCount)

		// By hash as well as by staleClients: a client that went stale after its hash
		// was read would otherwise be deleted with its sources left behind.
		clients := bson.M{"hash": bson.M{"$in": chunk}}
		for k, v := range staleClients {
			clients[k] = v
		}
		ctx, done, err = m.opAcquire()
		if err != nil {
			return result, err
		}
		res, err = m.db.Collection("clients").DeleteMany(ctx, clients)
		done(err)
		if err != nil {
			return result, err
		}
		result.Clients += int(res.DeletedCount)
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return result, err
	}
	res, err := m.db.Collection("sources").DeleteMany(ctx, staleSources)
	done(err)
	if err != nil {
		return result, err
	}
	result.Sources += int(res.DeletedCount)
	if expired, ok := opts.keptCutoff(now); ok {
		if ctx, done, err = m.opAcquire(); err != nil {
			return result, err
		}
		_, err = m.db.Collection("sources").DeleteMany(ctx,
			bson.M{"client_hash": keptClientHash, "online": false, "time_offer": bson.M{"$lt": expired}})
		done(err)
		if err != nil {
			return result, err
		}
	}

	// Two round-trips per batch rather than per file, bounded by the same batch
	// size the MySQL engine uses for its DELETEs.
	for start := 0; start < len(affected); start += batch {
		chunk := affected[start:min(start+batch, len(affected))]
		if _, err := m.refreshFileCounters(chunk, nil, nil); err != nil {
			logging.Errorf("mongodb cleanup recount files=%d failed: %v", len(chunk), err)
		}
	}

	// time_offer < cutoff, not just sources = 0: a file an offer is writing right
	// now also has sources = 0, between the offer's files upsert and its counter
	// refresh, and deleting it then left the offer's source without a file —
	// invisible to every search, which joins sources to files. The offer stamps
	// time_offer before it writes any source, so a file past the cutoff has no
	// offer in flight.
	if opts.KeepZeroSourceFiles {
		result.Files, err = m.deleteSourcelessFiles(cutoff, batch)
		return result, err
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return result, err
	}
	res, err = m.db.Collection("files").DeleteMany(ctx, bson.M{"sources": 0, "time_offer": bson.M{"$lt": cutoff}})
	done(err)
	if err != nil {
		return result, err
	}
	result.Files = int(res.DeletedCount)
	return result, nil
}

func (m *MongoDBEngine) ServersCount() int {
	m.serversMu.RLock()
	defer m.serversMu.RUnlock()
	return len(m.servers)
}

func (m *MongoDBEngine) AddServer(server Server) {
	m.serversMu.Lock()
	defer m.serversMu.Unlock()
	m.servers, _ = appendUniqueServer(m.servers, server)
}

func (m *MongoDBEngine) RemoveServer(server Server) bool {
	m.serversMu.Lock()
	defer m.serversMu.Unlock()
	var removed bool
	m.servers, removed = removeServer(m.servers, server)
	return removed
}

func (m *MongoDBEngine) ServersAll() []Server {
	m.serversMu.RLock()
	defer m.serversMu.RUnlock()
	return append([]Server(nil), m.servers...)
}

// mongoWordsFilter matches what a text leaf asks for against a field, word by word
// (wordsRegexp).
func mongoWordsFilter(field string, needle *textNeedle) bson.M {
	var parts []bson.M
	for _, words := range slices.Concat(needle.words, needle.phrases) {
		parts = append(parts, bson.M{field: bson.M{"$regex": wordsRegexp(words)}})
	}
	for _, literal := range needle.literals {
		parts = append(parts, bson.M{field: bson.M{"$regex": regexp.QuoteMeta(literal), "$options": "i"}})
	}
	if len(parts) == 1 {
		return parts[0]
	}
	return bson.M{"$and": parts}
}

// hoistTextLeaf reports whether the expression contains exactly one text leaf
// reachable through conjunctions only, and if so returns a $text search string that
// narrows the rows for it. The leaf itself stays in the filter: $text stems, so
// `star` finds `stars` there too, and the regex makes it whole words.
//
// The restriction exists because MongoDB requires a $match containing $text to be
// the first pipeline stage and forbids $text inside $or/$nor. Anything that does
// not qualify is matched by regex alone (see mongoFilter).
//
// Terms are emitted as quoted phrases so that multiple terms are AND-ed; an unquoted
// $text search would OR them.
func hoistTextLeaf(expr *SearchExpr) (string, bool) {
	if countTextLeaves(expr) != 1 {
		return "", false
	}
	return spineTextSearch(expr)
}

func countTextLeaves(expr *SearchExpr) int {
	if expr == nil {
		return 0
	}
	switch expr.Kind {
	case SearchText:
		return 1
	case SearchString:
		if expr.TagType == searchTypeText {
			return 1
		}
		return 0
	case SearchAnd, SearchOr, SearchAndNot:
		return countTextLeaves(expr.Left) + countTextLeaves(expr.Right)
	default:
		return 0
	}
}

// textLeafSearch returns the $text search string for a text leaf, with each term
// quoted so MongoDB requires all of them rather than any of them.
func textLeafSearch(expr *SearchExpr) (string, bool) {
	if expr == nil {
		return "", false
	}
	var raw string
	switch expr.Kind {
	case SearchText:
		raw = expr.Text
	case SearchString:
		if expr.TagType != searchTypeText {
			return "", false
		}
		raw = expr.ValueString
	default:
		return "", false
	}
	var quoted []string
	for _, term := range splitTerms(strings.ToLower(raw)) {
		for _, words := range wordRuns(term) {
			// The text index holds a stretch of a continuous script as one word, so
			// it cannot find a part of it.
			if hasContinuous(words) {
				continue
			}
			// One phrase per run: a phrase is matched literally, so `"spider-man"`
			// would miss `Spider.Man`.
			if text := words[0].Text; utf8.RuneCountInString(text) >= wordIndexMinRun {
				quoted = append(quoted, `"`+text+`"`)
			}
		}
	}
	if len(quoted) == 0 {
		return "", false
	}
	return strings.Join(quoted, " "), true
}

// spineTextSearch returns the $text search of the first text leaf reachable through
// conjunctions. It descends the left side of AND NOT only: the right side is negated.
func spineTextSearch(expr *SearchExpr) (string, bool) {
	if expr == nil {
		return "", false
	}
	switch expr.Kind {
	case SearchAnd:
		if search, ok := spineTextSearch(expr.Left); ok {
			return search, true
		}
		return spineTextSearch(expr.Right)
	case SearchAndNot:
		return spineTextSearch(expr.Left)
	}
	return textLeafSearch(expr)
}

// lookupSources resolves source documents to their clients in a single
// aggregation.
//
// This replaces up to 255 individual clients.FindOne round trips per call. Those
// also resolved by ed2k ID, which is reassigned when an address is recycled — so
// a stale source row could bind to whichever client currently holds that address
// and return that client's hash and port. Joining on the user hash cannot
// mis-bind, and mirrors the MySQL engine's INNER JOIN on clients.id.
func (m *MongoDBEngine) lookupSources(ctx context.Context, match bson.M) ([]Source, error) {
	// The batch holds every document the pipeline can return, so the reply ends the
	// cursor: with the server's default first batch of 101, every file with more
	// online sources than that cost a getMore.
	cur, err := m.db.Collection("sources").Aggregate(ctx, sourceLookupPipeline(match),
		options.Aggregate().SetBatchSize(MaxWireSources+1))
	if err != nil {
		logging.Errorf("mongodb source lookup failed (match=%v): %v", match, err)
		return nil, err
	}
	defer cur.Close(ctx)

	var docs []struct {
		Client struct {
			IDEd2K        uint32 `bson:"id_ed2k"`
			Port          uint16 `bson:"port"`
			Hash          []byte `bson:"hash"`
			CryptOptions  uint8  `bson:"crypt_options"`
			IPv6          []byte `bson:"ipv6"`
			IPv6Reachable bool   `bson:"ipv6_reachable"`
		} `bson:"client"`
	}
	if err := cur.All(ctx, &docs); err != nil {
		logging.Errorf("mongodb decode sources failed: %v", err)
		return nil, err
	}
	out := make([]Source, 0, len(docs))
	for _, d := range docs {
		out = append(out, Source{
			ID:            d.Client.IDEd2K,
			Port:          d.Client.Port,
			UserHash:      append([]byte(nil), d.Client.Hash...),
			CryptOptions:  d.Client.CryptOptions,
			IPv6:          append([]byte(nil), d.Client.IPv6...),
			IPv6Reachable: d.Client.IPv6Reachable,
		})
	}
	return out, nil
}

// mongoWholeResultBatch asks for a read's whole result in the first reply, for reads
// whose size is not known in advance. The server still ends a batch at 16 MiB (some
// 270,000 file keys), and only then does the driver need a getMore; with the default
// first batch of 101 documents, any sweep touching more files than that needed one.
const mongoWholeResultBatch = math.MaxInt32

// fileKey identifies a file document by its (hash, size) pair, matching the
// unique index.
type fileKey struct {
	hash []byte
	size uint64
}

// staleClientHashes lists the user hashes of the clients a sweep will delete.
// MongoDB has no foreign keys, so their source documents have to be removed
// explicitly — there is no cascade as there is on MySQL.
func (m *MongoDBEngine) staleClientHashes(ctx context.Context, filter bson.M) ([]any, error) {
	cur, err := m.db.Collection("clients").Find(ctx, filter,
		options.Find().SetProjection(bson.M{"hash": 1}).SetBatchSize(mongoWholeResultBatch))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var docs []struct {
		Hash []byte `bson:"hash"`
	}
	if err := cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	hashes := make([]any, 0, len(docs))
	for _, d := range docs {
		if !bytes.Equal(d.Hash, keptClientHash) {
			hashes = append(hashes, d.Hash)
		}
	}
	return hashes, nil
}

// affectedFileKeys lists the files that will lose at least one source, whether
// because the source itself aged out (staleSources, when not nil) or because its
// client did (staleHashes).
func (m *MongoDBEngine) affectedFileKeys(ctx context.Context, staleSources bson.M, staleHashes []any) ([]fileKey, error) {
	var clauses []bson.M
	if staleSources != nil {
		clauses = append(clauses, staleSources)
	}
	if len(staleHashes) > 0 {
		clauses = append(clauses, bson.M{"client_hash": bson.M{"$in": staleHashes}})
	}
	if len(clauses) == 0 {
		return nil, nil
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"$or": clauses}}},
		{{Key: "$group", Value: bson.M{
			"_id": bson.M{"file_hash": "$file_hash", "file_size": "$file_size"},
		}}},
	}, options.Aggregate().SetBatchSize(mongoWholeResultBatch))
	if err != nil {
		return nil, err
	}
	defer cur.Close(ctx)

	var docs []struct {
		ID struct {
			FileHash []byte `bson:"file_hash"`
			FileSize uint64 `bson:"file_size"`
		} `bson:"_id"`
	}
	if err := cur.All(ctx, &docs); err != nil {
		return nil, err
	}
	keys := make([]fileKey, 0, len(docs))
	for _, d := range docs {
		keys = append(keys, fileKey{hash: d.ID.FileHash, size: d.ID.FileSize})
	}
	return keys, nil
}

// indexedSources reads the sources that stages select, each joined to its client, and
// the _id of the last. The join comes after the stages, so a page reads its limit of
// sources and one client each, through the unique clients.hash index.
func (m *MongoDBEngine) indexedSources(ctx context.Context, stages ...bson.D) ([]IndexedSource, bson.RawValue, error) {
	pipeline := append(mongo.Pipeline(stages), bson.D{{Key: "$lookup", Value: bson.M{
		"from":         "clients",
		"localField":   "client_hash",
		"foreignField": "hash",
		"as":           "client",
	}}})
	cur, err := m.db.Collection("sources").Aggregate(ctx, pipeline,
		options.Aggregate().SetBatchSize(MaxBrowsePage+1))
	if err != nil {
		return nil, bson.RawValue{}, err
	}
	defer cur.Close(ctx)
	out := make([]IndexedSource, 0, 256)
	var last bson.RawValue
	for cur.Next(ctx) {
		var doc struct {
			ID         bson.RawValue `bson:"_id"`
			FileHash   []byte        `bson:"file_hash"`
			FileSize   uint64        `bson:"file_size"`
			ClientHash []byte        `bson:"client_hash"`
			ClientED2K uint32        `bson:"client_ed2k"`
			Name       string        `bson:"name"`
			Type       string        `bson:"type"`
			Title      string        `bson:"title"`
			Artist     string        `bson:"artist"`
			Album      string        `bson:"album"`
			Runtime    uint32        `bson:"length"`
			Bitrate    uint32        `bson:"bitrate"`
			Codec      string        `bson:"codec"`
			Online     bool          `bson:"online"`
			Complete   bool          `bson:"complete"`
			TimeOffer  time.Time     `bson:"time_offer"`
			Client     []struct {
				IDEd2K uint32 `bson:"id_ed2k"`
				Port   uint16 `bson:"port"`
			} `bson:"client"`
		}
		if err := cur.Decode(&doc); err != nil {
			return nil, bson.RawValue{}, err
		}
		last = doc.ID
		s := IndexedSource{
			File: File{
				Hash: doc.FileHash, Size: doc.FileSize, Name: doc.Name, Type: doc.Type,
				Title: doc.Title, Artist: doc.Artist, Album: doc.Album,
				Runtime: doc.Runtime, Bitrate: doc.Bitrate, Codec: doc.Codec,
			},
			ClientHash: doc.ClientHash,
			ClientID:   doc.ClientED2K,
			Online:     doc.Online,
			TimeOffer:  doc.TimeOffer,
		}
		if doc.Complete {
			s.File.Completed = 1
		}
		// Read the client's current id_ed2k and port from the joined client row so
		// UpdateClient (firewall recheck HighID promotion) is never reverted by a stale
		// sources.client_ed2k copy during Manticore reconcile.
		if len(doc.Client) > 0 {
			s.ClientID = doc.Client[0].IDEd2K
			s.ClientPort = doc.Client[0].Port
		}
		out = append(out, s)
	}
	return out, last, cur.Err()
}

// retainLastSources finds the files among keys that this sweep would leave without a
// source document and hands the last one to keptClientHash, dated when the file's last
// source left. A file that has a kept document from an earlier time gets that one
// re-dated. staleHashes are the clients the sweep deletes, with their offline sources.
func (m *MongoDBEngine) retainLastSources(keys []fileKey, cutoff time.Time, staleHashes map[string]struct{}, retained func([]IndexedSource)) error {
	hashes := make([]any, len(keys))
	wanted := make(map[offerKey]struct{}, len(keys))
	for i, key := range keys {
		hashes[i] = key.hash
		wanted[offerKey{hash: string(key.hash), size: key.size}] = struct{}{}
	}
	isKept := bson.M{"$eq": bson.A{"$client_hash", keptClientHash}}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return err
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"file_hash": bson.M{"$in": hashes}}}},
		{{Key: "$group", Value: bson.M{
			"_id":    bson.M{"file_hash": "$file_hash", "file_size": "$file_size"},
			"online": bson.M{"$sum": bson.M{"$cond": bson.A{"$online", 1, 0}}},
			// Offline, but not for long enough: stays unless its client goes.
			"recent": bson.M{"$push": bson.M{"$cond": bson.A{
				bson.M{"$and": bson.A{
					bson.M{"$not": bson.A{"$online"}},
					bson.M{"$not": bson.A{isKept}},
					bson.M{"$gte": bson.A{"$time_offer", cutoff}},
				}}, "$client_hash", "$$REMOVE"}}},
			"kept": bson.M{"$max": bson.M{"$cond": bson.A{isKept, "$_id", nil}}},
			"last": bson.M{"$max": bson.M{"$cond": bson.A{isKept, nil, bson.D{
				{Key: "at", Value: "$time_offer"}, {Key: "id", Value: "$_id"}}}}},
		}}},
		{{Key: "$match", Value: bson.M{"online": 0, "last": bson.M{"$ne": nil}}}},
	}, options.Aggregate().SetBatchSize(mongoWholeResultBatch))
	var groups []struct {
		ID struct {
			FileHash []byte `bson:"file_hash"`
			FileSize uint64 `bson:"file_size"`
		} `bson:"_id"`
		Recent [][]byte `bson:"recent"`
		Kept   any      `bson:"kept"`
		Last   struct {
			At time.Time `bson:"at"`
			ID any       `bson:"id"`
		} `bson:"last"`
	}
	if err == nil {
		err = cur.All(ctx, &groups)
	}
	done(err)
	if err != nil {
		return fmt.Errorf("find last sources: %w", err)
	}

	var models []mongo.WriteModel
	var ids bson.A
	for _, g := range groups {
		if _, ok := wanted[offerKey{hash: string(g.ID.FileHash), size: g.ID.FileSize}]; !ok {
			continue
		}
		if slices.ContainsFunc(g.Recent, func(hash []byte) bool { _, stale := staleHashes[string(hash)]; return !stale }) {
			continue
		}
		id := g.Kept
		if id == nil {
			id = g.Last.ID
		}
		ids = append(ids, id)
		models = append(models, mongo.NewUpdateOneModel().
			SetFilter(bson.M{"_id": id, "online": false}).
			SetUpdate(bson.M{"$set": bson.M{"client_hash": keptClientHash, "client_ed2k": 0, "complete": false, "time_offer": g.Last.At}}))
	}
	if len(models) == 0 {
		return nil
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return err
	}
	_, err = m.db.Collection("sources").BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false))
	done(err)
	if err != nil {
		return fmt.Errorf("retain last sources: %w", err)
	}
	if retained == nil {
		return nil
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return err
	}
	stored, _, err := m.indexedSources(ctx,
		bson.D{{Key: "$match", Value: bson.M{"_id": bson.M{"$in": ids}, "client_hash": keptClientHash}}})
	done(err)
	if err != nil {
		return fmt.Errorf("read retained sources: %w", err)
	}
	retained(stored)
	return nil
}

// deleteSourcelessFiles removes the files that count no source, have no kept source
// document and were not offered since cutoff, reading batch files at a time.
func (m *MongoDBEngine) deleteSourcelessFiles(cutoff time.Time, batch int) (int, error) {
	total := 0
	filter := bson.M{"sources": 0, "time_offer": bson.M{"$lt": cutoff}}
	for {
		ctx, done, err := m.opAcquire()
		if err != nil {
			return total, err
		}
		cur, err := m.db.Collection("files").Find(ctx, filter, options.Find().
			SetSort(bson.D{{Key: "_id", Value: 1}}).SetLimit(int64(batch)).SetBatchSize(int32(batch+1)).
			SetProjection(bson.M{"hash": 1, "size": 1}))
		var docs []struct {
			ID   any    `bson:"_id"`
			Hash []byte `bson:"hash"`
			Size uint64 `bson:"size"`
		}
		if err == nil {
			err = cur.All(ctx, &docs)
		}
		done(err)
		if err != nil || len(docs) == 0 {
			return total, err
		}
		filter["_id"] = bson.M{"$gt": docs[len(docs)-1].ID}

		hashes := make([]any, len(docs))
		for i, d := range docs {
			hashes[i] = d.Hash
		}
		if ctx, done, err = m.opAcquire(); err != nil {
			return total, err
		}
		held, err := m.affectedFileKeys(ctx, bson.M{"file_hash": bson.M{"$in": hashes}}, nil)
		done(err)
		if err != nil {
			return total, err
		}
		holds := make(map[offerKey]struct{}, len(held))
		for _, key := range held {
			holds[offerKey{hash: string(key.hash), size: key.size}] = struct{}{}
		}
		var gone bson.A
		for _, d := range docs {
			if _, ok := holds[offerKey{hash: string(d.Hash), size: d.Size}]; !ok {
				gone = append(gone, d.ID)
			}
		}
		if len(gone) > 0 {
			if ctx, done, err = m.opAcquire(); err != nil {
				return total, err
			}
			res, err := m.db.Collection("files").DeleteMany(ctx,
				bson.M{"_id": bson.M{"$in": gone}, "sources": 0, "time_offer": bson.M{"$lt": cutoff}})
			done(err)
			if err != nil {
				return total, err
			}
			total += int(res.DeletedCount)
		}
		if len(docs) < batch {
			return total, nil
		}
	}
}

// addFilesChunk writes at most offerBatchSize files prepared by prepareOfferBatch.
// Documents the server rejected individually are logged here; an error is returned
// only when an operation failed as a whole, which is what AddFiles retries.
func (m *MongoDBEngine) addFilesChunk(files []File, clientInfo ClientInfo) error {
	now := time.Now()
	mark := &offerMark{client: clientInfo.Hash, token: m.offerSeq.Add(1)}

	fileModels := make([]mongo.WriteModel, len(files))
	for i, file := range files {
		fileModels[i] = mongo.NewUpdateOneModel().
			SetFilter(bson.M{"hash": file.Hash, "size": file.Size}).
			SetUpdate(bson.M{"$set": bson.M{"hash": file.Hash, "size": file.Size, "time_offer": now}}).
			SetUpsert(true)
	}
	ctx, done, err := m.opAcquire()
	if err != nil {
		return fmt.Errorf("upsert files: %w", err)
	}
	res, bulkErr := m.db.Collection("files").BulkWrite(ctx, fileModels, options.BulkWrite().SetOrdered(false))
	done(bulkErr)
	// Ignore E11000 duplicate-key races on concurrent first-time upserts of the
	// same (hash, size): the winning client already created the file document, so
	// this client's source must still be stored.
	failedFiles, err := bulkFailures(res, bulkErr, true)
	if err != nil {
		return fmt.Errorf("upsert files: %w", err)
	}

	// A source is identified by (file, client hash). client_ed2k is kept as the
	// client's *current* address — GetSources needs it — but it must not be part
	// of the identity: LowIDs are per-session and HighIDs follow the IP, so
	// keying on it created a fresh source document on every reconnect. The old
	// ones then matched nothing in Disconnect and stayed online forever, while
	// the counter refresh counted every stale duplicate. MySQL keys on
	// (id_file, id_client), where id_client resolves through UNIQUE(hash).
	stored := make([]File, 0, len(files))
	sourceModels := make([]mongo.WriteModel, 0, len(files))
	for i, file := range files {
		if _, failed := failedFiles[i]; failed {
			continue
		}
		src := bson.M{
			"file_hash":   file.Hash,
			"file_size":   file.Size,
			"client_hash": clientInfo.Hash,
			"client_ed2k": clientInfo.ID,
			"name":        file.Name,
			"ext":         NormalizeExt(file.Name),
			"type":        file.Type,
			"title":       file.Title,
			"artist":      file.Artist,
			"album":       file.Album,
			"length":      file.Runtime,
			"bitrate":     file.Bitrate,
			"codec":       file.Codec,
			"online":      true,
			"complete":    file.Completed > 0,
			"time_offer":  now,
		}
		sourceModels = append(sourceModels, mongo.NewUpdateOneModel().
			SetFilter(bson.M{"file_hash": file.Hash, "file_size": file.Size, "client_hash": clientInfo.Hash}).
			SetUpdate(bson.M{"$set": src, "$min": bson.M{"live": mark.token}}).
			SetUpsert(true))
		stored = append(stored, file)
	}
	if len(sourceModels) == 0 {
		return nil
	}
	ctx, done, err = m.opAcquire()
	if err != nil {
		return fmt.Errorf("upsert sources: %w", err)
	}
	res, bulkErr = m.db.Collection("sources").BulkWrite(ctx, sourceModels, options.BulkWrite().SetOrdered(false))
	done(bulkErr)
	failedSources, err := bulkFailures(res, bulkErr, false)
	if err != nil {
		return fmt.Errorf("upsert sources: %w", err)
	}

	keys := make([]fileKey, 0, len(stored))
	for i, file := range stored {
		if _, failed := failedSources[i]; !failed {
			keys = append(keys, fileKey{hash: file.Hash, size: file.Size})
		}
	}
	fresh, err := m.refreshFileCounters(keys, &counterSource{ID: clientInfo.ID, Port: clientInfo.Port}, mark)
	// Added even when the write half of the refresh failed: the sources are online,
	// and a retry of the chunk finds them marked by this call and adds nothing.
	m.offeredMu.Lock()
	if _, connected := m.offered[string(clientInfo.Hash)]; connected {
		m.offered[string(clientInfo.Hash)] += fresh
	}
	m.offeredMu.Unlock()
	if err != nil {
		return fmt.Errorf("refresh counters: %w", err)
	}
	return nil
}

// onlineSources returns which files, among those with one of hashes, the client
// sources online now.
func (m *MongoDBEngine) onlineSources(clientHash []byte, hashes []any) (map[offerKey]struct{}, error) {
	ctx, done, err := m.opAcquire()
	if err != nil {
		return nil, err
	}
	cur, err := m.db.Collection("sources").Find(ctx,
		bson.M{"file_hash": bson.M{"$in": hashes}, "client_hash": clientHash, "online": true},
		options.Find().SetProjection(bson.M{"_id": 0, "file_hash": 1, "file_size": 1}).SetBatchSize(int32(len(hashes)+1)))
	if err != nil {
		done(err)
		return nil, err
	}
	var docs []struct {
		FileHash []byte `bson:"file_hash"`
		FileSize uint64 `bson:"file_size"`
	}
	err = cur.All(ctx, &docs)
	_ = cur.Close(ctx)
	done(err)
	if err != nil {
		return nil, err
	}
	online := make(map[offerKey]struct{}, len(docs))
	for _, d := range docs {
		online[offerKey{hash: string(d.FileHash), size: d.FileSize}] = struct{}{}
	}
	return online, nil
}

// refreshFileCounters recomputes files.sources / files.completed for a set of files in
// two round-trips: one aggregate over their sources, one unordered bulk update.
//
// src stamps the offering client's address onto every file, which is what an offer
// wants. A cleanup sweep passes nil and source_id/source_port are left alone: the
// sweep has no offering client, and writing zeros would wipe the last known source
// address. A file with no source left is written as zero, not skipped — that is
// exactly the case where a stale count would otherwise persist forever.
//
// With a mark, it also returns how many of the files in keys that client newly
// sources; see offerMark. The count is valid whenever the aggregate ran, even if
// the write after it failed.
func (m *MongoDBEngine) refreshFileCounters(keys []fileKey, src *counterSource, mark *offerMark) (fresh int, err error) {
	if len(keys) == 0 {
		return 0, nil
	}
	hashes := make([]any, len(keys))
	for i, key := range keys {
		hashes[i] = key.hash
	}

	// Matched on file_hash alone, which leads the {file_hash, file_size} index; the
	// same hash at a size outside keys is grouped too and ignored below.
	ctx, done, err := m.opAcquire()
	if err != nil {
		return 0, fmt.Errorf("aggregate counters: %w", err)
	}
	// The batch size is set so every group arrives with the aggregate's reply. The
	// server's default first batch is 101 documents, which would cost a 200-file offer
	// a getMore. One more than len(keys), not len(keys): a batch the results fill
	// exactly leaves the cursor open, and the driver then spends a getMore learning
	// it is empty — measured on every offer, one file included. Callers bound
	// len(keys), and a group is well under 100 bytes, so this stays far inside the
	// 16 MB reply limit.
	group := bson.M{
		"_id":       bson.M{"file_hash": "$file_hash", "file_size": "$file_size"},
		"sources":   bson.M{"$sum": bson.M{"$cond": []any{bson.M{"$eq": []any{"$client_hash", keptClientHash}}, 0, 1}}},
		"completed": bson.M{"$sum": bson.M{"$cond": []any{"$complete", 1, 0}}},
	}
	if mark != nil {
		group["fresh"] = bson.M{"$sum": bson.M{"$cond": []any{
			bson.M{"$and": []any{
				bson.M{"$eq": []any{"$client_hash", mark.client}},
				bson.M{"$eq": []any{"$live", mark.token}},
			}}, 1, 0}}}
	}
	cur, err := m.db.Collection("sources").Aggregate(ctx, mongo.Pipeline{
		{{Key: "$match", Value: bson.M{"file_hash": bson.M{"$in": hashes}}}},
		{{Key: "$group", Value: group}},
	}, options.Aggregate().SetBatchSize(int32(len(keys)+1)))
	if err != nil {
		done(err)
		return 0, fmt.Errorf("aggregate counters: %w", err)
	}
	var groups []struct {
		ID struct {
			FileHash []byte `bson:"file_hash"`
			FileSize uint64 `bson:"file_size"`
		} `bson:"_id"`
		Sources   int32 `bson:"sources"`
		Completed int32 `bson:"completed"`
		Fresh     int32 `bson:"fresh"`
	}
	err = cur.All(ctx, &groups)
	_ = cur.Close(ctx)
	done(err)
	if err != nil {
		return 0, fmt.Errorf("decode counters: %w", err)
	}
	type counters struct{ sources, completed, fresh int32 }
	byKey := make(map[offerKey]counters, len(groups))
	for _, g := range groups {
		byKey[offerKey{hash: string(g.ID.FileHash), size: g.ID.FileSize}] = counters{g.Sources, g.Completed, g.Fresh}
	}

	models := make([]mongo.WriteModel, len(keys))
	for i, key := range keys {
		c := byKey[offerKey{hash: string(key.hash), size: key.size}]
		fresh += int(c.fresh)
		set := bson.M{"sources": c.sources, "completed": c.completed}
		if src != nil {
			set["source_id"] = src.ID
			set["source_port"] = src.Port
		}
		models[i] = mongo.NewUpdateOneModel().
			SetFilter(bson.M{"hash": key.hash, "size": key.size}).
			SetUpdate(bson.M{"$set": set})
	}
	writeCtx, writeDone, err := m.opAcquire()
	if err != nil {
		return fresh, fmt.Errorf("write counters: %w", err)
	}
	_, err = m.db.Collection("files").BulkWrite(writeCtx, models, options.BulkWrite().SetOrdered(false))
	writeDone(err)
	if err != nil {
		return fresh, fmt.Errorf("write counters: %w", err)
	}
	return fresh, nil
}

// mongoIndex is one index ensureIndexes maintains.
type mongoIndex struct {
	collection string
	// name is spelled out rather than left to the driver, and must equal what the
	// driver generates from keys (each field_value, joined by "_"). Deployments from
	// before names were explicit carry the generated name; the same keys under any
	// other name would be a conflict, not a match.
	name   string
	keys   bson.D
	unique bool
	// expireAfter makes it a TTL index: documents go once the keyed date is this old.
	expireAfter *int32
	// partial restricts the index to matching documents, e.g. so a unique key
	// ignores rows whose field is not set yet.
	partial bson.D
}

// mongoIndexMigrationTimeout bounds the startup index pass, which builds the
// indexes an older build's database lacks.
const mongoIndexMigrationTimeout = 2 * time.Hour

// mongoIndexes is every index the engine relies on.
var mongoIndexes = []mongoIndex{
	{collection: "clients", name: "hash_1", keys: bson.D{{Key: "hash", Value: 1}}, unique: true},
	// Backs both the online count and the stale-row sweep. Composite for the same
	// reason as the MySQL side: `online` leads so the count uses it, and
	// time_login covers the sweep's second predicate.
	{collection: "clients", name: "online_1_time_login_1", keys: bson.D{{Key: "online", Value: 1}, {Key: "time_login", Value: 1}}},
	{collection: "sources", name: "online_1_time_offer_1", keys: bson.D{{Key: "online", Value: 1}, {Key: "time_offer", Value: 1}}},
	{collection: "files", name: "hash_1_size_1", keys: bson.D{{Key: "hash", Value: 1}, {Key: "size", Value: 1}}, unique: true},
	// Source identity is (file, client hash). Assumes an empty database: there is
	// no drop of the previous client_ed2k index and no backfill of client_hash,
	// so an existing deployment would need its sources collection cleared.
	{collection: "sources", name: "file_hash_1_file_size_1_client_hash_1", keys: bson.D{{Key: "file_hash", Value: 1}, {Key: "file_size", Value: 1}, {Key: "client_hash", Value: 1}}, unique: true},
	// GetSources: {file_hash, file_size, online: true} newest offer first, answered
	// by an index scan that stops after sourceCandidates keys. Without it a popular
	// file's every source was read and sorted in memory on each request. It replaces
	// file_hash_1_file_size_1, which is its prefix and is in obsoleteMongoIndexes,
	// so a database created before has it dropped on the next start.
	{collection: "sources", name: "file_hash_1_file_size_1_online_1_time_offer_-1", keys: bson.D{{Key: "file_hash", Value: 1}, {Key: "file_size", Value: 1}, {Key: "online", Value: 1}, {Key: "time_offer", Value: -1}}},
	{collection: "sources", name: "name_text", keys: bson.D{{Key: "name", Value: "text"}}},
	{collection: "sources", name: "ext_1", keys: bson.D{{Key: "ext", Value: 1}}},
	// Disconnect, RelatedFiles, and the stale-row sweep select sources by client_hash
	// (with online=true or online=false). client_hash leads so bare client_hash lookups
	// stay covered too.
	{collection: "sources", name: "client_hash_1_online_1", keys: bson.D{{Key: "client_hash", Value: 1}, {Key: "online", Value: 1}}},
	// Serves BrowseFiles (sources > 0) and CleanupStale (sources = 0 AND time_offer < cutoff).
	{collection: "files", name: "sources_1_time_offer_1", keys: bson.D{{Key: "sources", Value: 1}, {Key: "time_offer", Value: 1}}},
	// Serves Disconnect/UpdateClient result-source lookup without scanning all sources.
	{collection: "files", name: "source_id_1_source_port_1", keys: bson.D{{Key: "source_id", Value: 1}, {Key: "source_port", Value: 1}}},
	{collection: "files", name: "completed_1", keys: bson.D{{Key: "completed", Value: 1}}},
}

// obsoleteMongoIndexes are indexes an earlier version created that ensureIndexes
// drops when it finds them; only collection and name are used. Each one only cost
// write time and WiredTiger RAM once a later index replaced it or queries could not use it.
var obsoleteMongoIndexes = []mongoIndex{
	// A prefix of file_hash_1_file_size_1_online_1_time_offer_-1 (and of the unique
	// file_hash_1_file_size_1_client_hash_1), which replaced it.
	{collection: "sources", name: "file_hash_1_file_size_1"},
	// Unanchored case-insensitive regexes cannot use a B-tree index on 255-byte names.
	{collection: "sources", name: "name_1"},
	// Low-selectivity single-field indexes that bloated WiredTiger cache and slowed offers.
	{collection: "sources", name: "type_1"},
	{collection: "sources", name: "codec_1"},
	{collection: "sources", name: "bitrate_1"},
	{collection: "sources", name: "length_1"},
	{collection: "sources", name: "file_size_1"},
	// Replaced by client_hash_1_online_1 and sources_1_time_offer_1.
	{collection: "sources", name: "client_hash_1"},
	{collection: "files", name: "sources_1"},
}

func (m *MongoDBEngine) ensureIndexes(ctx context.Context) (created, dropped []string, err error) {
	if !m.cfg.SkipFullTextIndex {
		return m.ensureIndexList(ctx, mongoIndexes, obsoleteMongoIndexes)
	}
	desired := make([]mongoIndex, 0, len(mongoIndexes))
	obsolete := make([]mongoIndex, 0, len(obsoleteMongoIndexes)+1)
	obsolete = append(obsolete, obsoleteMongoIndexes...)
	for _, idx := range mongoIndexes {
		if idx.collection == "sources" && idx.name == "name_text" {
			obsolete = append(obsolete, idx)
			continue
		}
		desired = append(desired, idx)
	}
	return m.ensureIndexList(ctx, desired, obsolete)
}

// ensureIndexList is ensureIndexes for any list, so the account collections can keep
// their own, created only when accounts are enabled.
//
// An obsolete index is only dropped from a collection whose creates succeeded in
// the same pass, so an index that replaced it is in place before it goes. Only
// collections that indexes names are visited.
func (m *MongoDBEngine) ensureIndexList(ctx context.Context, indexes, obsolete []mongoIndex) (created, dropped []string, err error) {
	var order []string
	byCollection := map[string][]mongoIndex{}
	for _, idx := range indexes {
		if _, ok := byCollection[idx.collection]; !ok {
			order = append(order, idx.collection)
		}
		byCollection[idx.collection] = append(byCollection[idx.collection], idx)
	}

	var errs []error
	started := false
	start := func() {
		if !started {
			started = true
			logging.Infof("mongodb: starting migration: index changes (may take a while on a large collection)")
		}
	}
	for _, collection := range order {
		view := m.db.Collection(collection).Indexes()
		// A collection that does not exist yet lists as empty, not as an error.
		specs, err := view.ListSpecifications(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s indexes: %w", collection, err))
			continue
		}
		existing := make(map[string]struct{}, len(specs))
		for _, spec := range specs {
			existing[spec.Name] = struct{}{}
		}
		var missing []mongo.IndexModel
		var names []string
		for _, idx := range byCollection[collection] {
			if _, ok := existing[idx.name]; ok {
				continue
			}
			opts := options.Index().SetName(idx.name)
			if idx.unique {
				opts.SetUnique(true)
			}
			if idx.expireAfter != nil {
				opts.SetExpireAfterSeconds(*idx.expireAfter)
			}
			if idx.partial != nil {
				opts.SetPartialFilterExpression(idx.partial)
			}
			missing = append(missing, mongo.IndexModel{Keys: idx.keys, Options: opts})
			names = append(names, idx.name)
		}
		if len(missing) > 0 {
			start()
			if _, err := view.CreateMany(ctx, missing); err != nil {
				errs = append(errs, fmt.Errorf("create %s indexes %s: %w", collection, strings.Join(names, ","), err))
				continue
			}
			for _, name := range names {
				created = append(created, collection+"."+name)
			}
		}
		for _, idx := range obsolete {
			if idx.collection != collection {
				continue
			}
			if _, ok := existing[idx.name]; !ok {
				continue
			}
			start()
			if err := view.DropOne(ctx, idx.name); err != nil {
				errs = append(errs, fmt.Errorf("drop %s index %s: %w", collection, idx.name, err))
				continue
			}
			dropped = append(dropped, collection+"."+idx.name)
		}
	}
	return created, dropped, errors.Join(errs...)
}

// opAcquire acquires one guard slot for an internal DB round-trip and returns a
// done callback that must receive the operation's error so fast network/topology
// failures count against the circuit breaker.
func (m *MongoDBEngine) opAcquire() (context.Context, func(error), error) {
	return m.guard.acquire(m.cfg.Timeout)
}

// callAcquire is opAcquire derived from the caller's context, for accounts and ed3k.
func (m *MongoDBEngine) callAcquire(ctx context.Context) (context.Context, func(error), error) {
	return m.guard.acquireFrom(ctx, m.cfg.Timeout)
}

// maintenanceAcquire is callAcquire with no guard deadline for unbounded sweeps.
func (m *MongoDBEngine) maintenanceAcquire(ctx context.Context) (context.Context, func(error), error) {
	return m.guard.acquireFrom(ctx, noDeadline)
}

// bulkFailures splits the result of an unordered BulkWrite.
//
// A BulkWriteException that names write errors means every other model was applied:
// the failed indices are logged and returned, and the error is not. When ignoreDupKey
// is true, E11000 duplicate-key races on concurrent first-time upserts are treated as
// succeeded rather than failed. Anything else — a timeout, a dropped connection, a
// document the driver could not encode, a write concern failure — gives no way to tell
// what was written, so it is returned whole for the caller to retry.
func bulkFailures(_ *mongo.BulkWriteResult, err error, ignoreDupKey bool) (map[int]struct{}, error) {
	failed := map[int]struct{}{}
	if err == nil {
		return failed, nil
	}
	var bwe mongo.BulkWriteException
	if !errors.As(err, &bwe) || len(bwe.WriteErrors) == 0 || bwe.WriteConcernError != nil {
		return nil, err
	}
	for _, we := range bwe.WriteErrors {
		if ignoreDupKey && we.Code == 11000 {
			continue
		}
		failed[we.Index] = struct{}{}
		logging.Errorf("mongodb bulk write rejected model %d: code=%d %s", we.Index, we.Code, we.Message)
	}
	return failed, nil
}

// logMongoAddFileError reports one file that could not be stored even on its own.
func logMongoAddFileError(file File, clientInfo ClientInfo, err error) {
	logging.Errorf("mongodb add file hash=%x size=%d client=%x name=%q type=%q failed: %v",
		file.Hash, file.Size, clientInfo.Hash, file.Name, file.Type, err)
}

// sourceLookupPipeline joins the newest sourceCandidates sources matching match to
// their clients and returns the best MaxWireSources of them: see sourceCandidates.
//
// The first sort is by time_offer alone. Both callers match online: true, so the online sort
// key that used to lead ordered nothing, and without it
// file_hash_1_file_size_1_online_1_time_offer_-1 returns the documents already in
// order: sourceCandidates index keys read instead of every source of a popular file.
func sourceLookupPipeline(match bson.M) mongo.Pipeline {
	return mongo.Pipeline{
		{{Key: "$match", Value: match}},
		{{Key: "$sort", Value: bson.D{{Key: "time_offer", Value: -1}}}},
		{{Key: "$limit", Value: int64(sourceCandidates)}},
		{{Key: "$lookup", Value: bson.M{
			"from":         "clients",
			"localField":   "client_hash",
			"foreignField": "hash",
			"as":           "client",
		}}},
		{{Key: "$unwind", Value: "$client"}},
		{{Key: "$match", Value: bson.M{"client.online": true}}},
		{{Key: "$addFields", Value: bson.M{"direct": mongoSourceDirect("$client.")}}},
		{{Key: "$sort", Value: bson.D{{Key: "direct", Value: -1}, {Key: "time_offer", Value: -1}}}},
		{{Key: "$limit", Value: int64(MaxWireSources)}},
		{{Key: "$project", Value: bson.M{"client": 1}}},
	}
}

// mongoSearchPipeline builds FindBySearch's aggregation over sources: one document
// per matching file, with the counters of its files document, at most
// MaxSearchResults of them, best first. It returns false, after logging why, for an
// expression that yields no usable filter.
//
// A $text match must be the very first pipeline stage, and $text is illegal
// inside $or/$nor. So we hoist a single text leaf to stage 0 only when it sits
// on the AND spine; anything else falls back to regex matching, which composes
// anywhere. See hoistTextLeaf.
//
// Every result carries files.sources/completed/source_id/source_port, so files is
// always joined — leaving it out for a plain text search is what once made every
// such result report Sources:0. Where it is joined depends on the filter:
//   - A sources or completed term reads the files document, so every candidate
//     source is joined before the filter.
//   - Any other filter needs only sources, so it is applied and the sources grouped
//     per file first. A text search then sorts by score and joins only the page it
//     returns; any other search sorts by source count, so it joins each distinct
//     file once.
//
// Joining per source was measured at ~330 ms for a search matching 10,000 sources
// of 200 files. $unwind without preserveNullAndEmptyArrays drops a file with no
// files document, which cannot happen (AddFile upserts the file before the source)
// and matches the MySQL engine's INNER JOIN files.
func mongoSearchPipeline(expr *SearchExpr) (mongo.Pipeline, bool) {
	// The same guard as the MySQL engine: a search with no indexable keyword
	// would end in a regex collection scan.
	if SearchNeedsScan(expr, DialectMySQL) {
		logging.Debugf("mongodb search: no indexable keyword, dropping query")
		return nil, false
	}
	textSearch, hoisted := hoistTextLeaf(expr)
	fullMatch, needsFile, pruned := mongoFilterNode(expr)
	if pruned || fullMatch == nil {
		logging.Errorf("mongodb search: search expression produced no filter, dropping query")
		return nil, false
	}

	pipeline := mongo.Pipeline{}
	if hoisted {
		// $meta:"textScore" is captured immediately after the $text stage, before
		// any $lookup, so the score survives into $group.
		pipeline = append(pipeline,
			bson.D{{Key: "$match", Value: bson.M{"$text": bson.M{"$search": textSearch}}}},
			bson.D{{Key: "$addFields", Value: bson.M{"_textScore": bson.M{"$meta": "textScore"}}}},
		)
	}

	byScore := bson.D{{Key: "$sort", Value: bson.D{{Key: "score", Value: -1}}}}
	bySources := bson.D{{Key: "$sort", Value: bson.D{{Key: "sources", Value: -1}}}}
	limit := bson.D{{Key: "$limit", Value: int64(MaxSearchResults)}}
	order := bySources
	if hoisted {
		order = byScore
	}

	if needsFile {
		if sourceMatch := mongoSourceConjunctFilter(expr); sourceMatch != nil {
			pipeline = append(pipeline, bson.D{{Key: "$match", Value: sourceMatch}})
		}
		pipeline = append(pipeline, mongoFileJoin("$file_hash", "$file_size")...)
		pipeline = append(pipeline,
			bson.D{{Key: "$match", Value: fullMatch}},
			bson.D{{Key: "$group", Value: mongoSearchGroup(hoisted, true)}},
			order, limit,
		)
		return pipeline, true
	}
	pipeline = append(pipeline, bson.D{{Key: "$match", Value: fullMatch}})
	pipeline = append(pipeline, bson.D{{Key: "$group", Value: mongoSearchGroup(hoisted, false)}})
	if hoisted {
		pipeline = append(pipeline, byScore, limit)
		return append(pipeline, mongoFileCounterStages()...), true
	}
	pipeline = append(pipeline, mongoFileCounterStages()...)
	return append(pipeline, bySources, limit), true
}

// mongoSearchGroup folds the sources of one file into one search result: the first
// source's metadata, the best text score of them when score is set, and the files
// counters when counters is set, which needs the file joined in as "file" before.
func mongoSearchGroup(score, counters bool) bson.M {
	group := bson.M{
		"_id":     bson.M{"hash": "$file_hash", "size": "$file_size"},
		"hash":    bson.M{"$first": "$file_hash"},
		"size":    bson.M{"$first": "$file_size"},
		"name":    bson.M{"$first": "$name"},
		"type":    bson.M{"$first": "$type"},
		"title":   bson.M{"$first": "$title"},
		"artist":  bson.M{"$first": "$artist"},
		"album":   bson.M{"$first": "$album"},
		"runtime": bson.M{"$first": "$length"},
		"bitrate": bson.M{"$first": "$bitrate"},
		"codec":   bson.M{"$first": "$codec"},
	}
	// Only carry a relevance score when a $text stage actually produced one;
	// referencing $meta without it fails the whole aggregation.
	if score {
		group["score"] = bson.M{"$max": "$_textScore"}
	}
	if counters {
		group["sources"] = bson.M{"$first": "$file.sources"}
		group["completed"] = bson.M{"$first": "$file.completed"}
		group["source_id"] = bson.M{"$first": "$file.source_id"}
		group["source_port"] = bson.M{"$first": "$file.source_port"}
	}
	return group
}

// mongoFileCounterStages joins each grouped search result to its files document and
// copies the counters onto the result.
func mongoFileCounterStages() []bson.D {
	return append(mongoFileJoin("$hash", "$size"),
		bson.D{{Key: "$addFields", Value: bson.M{
			"sources":     "$file.sources",
			"completed":   "$file.completed",
			"source_id":   "$file.source_id",
			"source_port": "$file.source_port",
		}}},
		bson.D{{Key: "$project", Value: bson.M{"file": 0}}},
	)
}

// mongoFileJoin joins the files document whose hash and size equal the given
// field paths, as "file".
func mongoFileJoin(hashField, sizeField string) []bson.D {
	return []bson.D{
		{{Key: "$lookup", Value: bson.M{
			"from": "files",
			"let":  bson.M{"h": hashField, "s": sizeField},
			"pipeline": mongo.Pipeline{
				{{Key: "$match", Value: bson.M{
					"$expr": bson.M{
						"$and": []bson.M{
							{"$eq": []any{"$hash", "$$h"}},
							{"$eq": []any{"$size", "$$s"}},
						},
					},
				}}},
			},
			"as": "file",
		}}},
		{{Key: "$unwind", Value: "$file"}},
	}
}

// decodeMongoSearchFiles reads the results of a search pipeline.
func decodeMongoSearchFiles(ctx context.Context, cur *mongo.Cursor) ([]File, error) {
	var out []File
	for cur.Next(ctx) {
		var doc mongoSearchDoc
		if err := cur.Decode(&doc); err != nil {
			continue
		}
		out = append(out, doc.file())
	}
	return out, cur.Err()
}

// mongoSearchDoc is one grouped search result as the pipelines produce it.
type mongoSearchDoc struct {
	Hash       []byte  `bson:"hash"`
	Size       uint64  `bson:"size"`
	Name       string  `bson:"name"`
	Type       string  `bson:"type"`
	Title      string  `bson:"title"`
	Artist     string  `bson:"artist"`
	Album      string  `bson:"album"`
	Runtime    uint32  `bson:"runtime"`
	Bitrate    uint32  `bson:"bitrate"`
	Codec      string  `bson:"codec"`
	Sources    uint32  `bson:"sources"`
	Completed  uint32  `bson:"completed"`
	SourceID   uint32  `bson:"source_id"`
	SourcePort uint16  `bson:"source_port"`
	Score      float64 `bson:"score"`
	// Rel is a related search's weight: how many of the seeds' clients share it.
	Rel int `bson:"rel"`
}

func (doc mongoSearchDoc) file() File {
	return File{
		Hash: doc.Hash, Name: doc.Name, Size: doc.Size, Type: doc.Type,
		Sources: doc.Sources, Completed: doc.Completed, Title: doc.Title, Artist: doc.Artist,
		Album: doc.Album, Runtime: doc.Runtime, Bitrate: doc.Bitrate, Codec: doc.Codec,
		SourceID: doc.SourceID, SourcePort: doc.SourcePort,
	}
}

// chunkAny splits items into consecutive slices of at most size elements.
func chunkAny(items []any, size int) [][]any {
	var chunks [][]any
	for start := 0; start < len(items); start += size {
		chunks = append(chunks, items[start:min(start+size, len(items))])
	}
	return chunks
}

// mongoOperators maps a numeric leaf's operator to MongoDB, indexed by SearchOp*.
var mongoOperators = [...]string{"$eq", "$gt", "$lt", "$gte", "$lte", "$ne"}

// mongoNumericField is the field a numeric leaf's tag constrains, and whether it lives
// on the joined files document (so the pipeline needs its $lookup).
func mongoNumericField(tag uint8) (field string, needsFile, ok bool) {
	switch tag {
	case SearchTagSize:
		return "file_size", false, true
	case SearchTagSources:
		return "file.sources", true, true
	case SearchTagComplete:
		return "file.completed", true, true
	case SearchTagBitrate:
		return "bitrate", false, true
	case SearchTagLength:
		return "length", false, true
	}
	return "", false, false
}

// syncIndexes runs ensureIndexes and logs what it changed. Its own deadline: one
// listIndexes per collection, plus a create or drop only where the database
// differs from mongoIndexes. Building a new index on a large collection after an
// upgrade takes far longer than one operation's timeout, so the pass gets
// mongoIndexMigrationTimeout; a current database only pays the listIndexes calls.
func (m *MongoDBEngine) syncIndexes(ctx context.Context) {
	indexCtx, indexCancel := context.WithTimeout(ctx, mongoIndexMigrationTimeout)
	created, dropped, err := m.ensureIndexes(indexCtx)
	indexCancel()
	if len(created) > 0 {
		logging.Infof("mongodb: created indexes %s", strings.Join(created, ", "))
	}
	if len(dropped) > 0 {
		logging.Infof("mongodb: dropped obsolete indexes %s", strings.Join(dropped, ", "))
	}
	if err != nil {
		logging.Errorf("mongodb ensure indexes failed: %v", err)
	}
}

// mongoSourceDirect is true for a client that can be connected to directly; see
// sourceCandidates. prefix is where its fields are, such as "$client.".
func mongoSourceDirect(prefix string) bson.M {
	return bson.M{"$or": bson.A{
		bson.M{"$gt": bson.A{prefix + "id_ed2k", maxLowID}},
		bson.M{"$eq": bson.A{prefix + "ipv6_reachable", true}},
	}}
}

// mongoBatchClientLookup joins a group's client_hashes, newest offer first, to the
// clients and keeps the best MaxWireSources of them, in the order sourceLookupPipeline
// returns.
func mongoBatchClientLookup() bson.D {
	return bson.D{{Key: "$lookup", Value: bson.M{
		"from":         "clients",
		"localField":   "client_hashes",
		"foreignField": "hash",
		"let":          bson.M{"newest": "$client_hashes"},
		"pipeline": mongo.Pipeline{
			{{Key: "$match", Value: bson.M{"online": true}}},
			{{Key: "$addFields", Value: bson.M{
				"direct": mongoSourceDirect("$"),
				"age":    bson.M{"$indexOfArray": bson.A{"$$newest", "$hash"}},
			}}},
			{{Key: "$sort", Value: bson.D{{Key: "direct", Value: -1}, {Key: "age", Value: 1}}}},
			{{Key: "$limit", Value: int64(MaxWireSources)}},
			{{Key: "$project", Value: bson.M{
				"_id": 0, "id_ed2k": 1, "port": 1, "hash": 1,
				"crypt_options": 1, "ipv6": 1, "ipv6_reachable": 1,
			}}},
		},
		"as": "clients",
	}}}
}
