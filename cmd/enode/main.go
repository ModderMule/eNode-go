package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"enode/admin"
	"enode/config"
	"enode/ed2k"
	"enode/internal/handoff"
	"enode/internal/netbind"
	"enode/logging"
	"enode/memguard"
	"enode/meta"
	"enode/netfilter"
	"enode/spamfilter"
	"enode/storage"
)

const backgroundEnvKey = "ENODE_BACKGROUND"

// reindexManticore is the -reindex-manticore flag: storage.manticore's table is
// recreated at startup. A table of ours that drifted is migrated without it; the
// flag forces a rebuild and recreates a table the check refuses as not ours. The
// server runs meanwhile, its searches on the database until the rebuild is done.
var reindexManticore bool

func main() {
	configPath := flag.String("config", "enode.config.yaml", "path to YAML config")
	daemon := flag.Bool("daemon", false, "run in background")
	updateFilters := flag.Bool("update-filters", false, "download the content filter hash lists once and exit")
	flag.BoolVar(&reindexManticore, "reindex-manticore", false,
		"drop and recreate the storage.manticore table at startup and rebuild it from the database")
	validate := flag.Bool("validate", false, "check the config file and exit (non-zero on errors); binds nothing")
	flag.Parse()

	if *validate {
		if err := runValidate(*configPath, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	// Before anything binds: a process started by a handover adopts its
	// predecessor's sockets as it binds them.
	if err := handoff.Init(); err != nil {
		log.Fatalf("%v", err)
	}

	if *updateFilters {
		if err := runUpdateFilters(context.Background(), *configPath, os.Stdout); err != nil {
			log.Fatalf("update filters: %v", err)
		}
		return
	}

	if *daemon && os.Getenv(backgroundEnvKey) != "1" {
		pid, err := startBackgroundProcess(filterDaemonArgs(os.Args[1:]))
		if err != nil {
			log.Fatalf("start background process failed: %v", err)
		}
		log.Printf("enode started in background, pid=%d", pid)
		return
	}

	// SIGINT/SIGTERM cancel the context, which returns run() and lets its defers
	// execute. Previously main ended in `select {}`, so every defer below —
	// engine.Close(), the listener closes, the cleanup stoppers — was unreachable
	// and only gave the appearance of a graceful shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, *configPath); err != nil {
		logging.Errorf("enode exiting: %v", err)
		os.Exit(1)
	}
	logging.Infof("enode stopped cleanly")
}

// run holds the whole server lifetime. It returns when ctx is cancelled, so the
// defers registered inside it actually run.
//
// Errors after this point are returned rather than passed to logging.Fatalf:
// that is zap's Fatalf, which calls os.Exit(1) and therefore skips every defer
// already registered — including engine.Close(). A signal handler alone would
// not have fixed those paths.
func run(ctx context.Context, configPath string) error {
	// cancel also ends the server once it has handed over to a successor; handedOff
	// tells the defers below that it did. inherited is the successor's side: this
	// process was started by a handover and takes over before it serves.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var handedOff atomic.Bool
	inherited := handoff.Inherited()

	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("config load failed: %w", err)
	}
	// Logging is configured before the dynIp probe so its warnings survive. The
	// probe used to run first and exit via the stdlib logger on failure, and
	// -daemon wires stderr to /dev/null — so a daemonized server that could not
	// reach the internet died with no diagnostic anywhere.
	if err := logging.SetOutput(cfg.LogFile, cfg.LogRotate.Options()); err != nil {
		return fmt.Errorf("config logFile invalid: %w", err)
	}
	if err := logging.SetLevelFromString(cfg.LogLevel); err != nil {
		return fmt.Errorf("config logLevel invalid: %w", err)
	}
	logging.Infof("welcome: enode starting (config=%s)", configPath)
	if cfg.NAT.ServerIndependent != nil {
		logging.Warnf("natTraversal.serverIndependent is retired and ignored: PR_NAT pairs only clients logged in here")
	}
	// The memory guard: a soft GC limit, and cache shedding near it. Caches register
	// as they are built. See docs/memory-guard.md.
	memGuard := memguard.New(cfg.Memory)
	memGuard.Start(ctx)
	// The config exactly as the file had it, before dynIp is replaced by its resolved
	// value below: a config reload compares the file against this.
	bootFileCfg := cfg
	// Outbound dials leave from the bind address, the dynIp probe below included.
	// See internal/netbind.
	netbind.SetSource(cfg.Address)

	resolvedDynIP, resolvedByURL, err := resolveDynIPValue(cfg.DynIP, cfg.TestURLs, 0)
	if err != nil {
		// Not fatal. Every consumer of DynIP already degrades: firstRoutableIP
		// prefers cfg.Address, serverIdentitySeed falls back to the hostname, and
		// the NAT endpoint has its own fallback. Refusing to boot because a
		// third-party echo service is unreachable is far harsher than warranted.
		logging.Warnf("dynIp auto resolve failed, continuing without it: %v", err)
		resolvedDynIP = ""
	}
	if resolvedByURL != "" {
		logging.Infof("dynIp auto resolved: %s (url=%s)", resolvedDynIP, resolvedByURL)
	}
	cfg.DynIP = resolvedDynIP

	// The server's own public IPv6 (advertised via CT_MOD_SVR_IP_V6). Only resolved
	// when IPv6 is enabled; failure is non-fatal, exactly like the IPv4 path.
	var serverIPv6 []byte
	if cfg.IPv6.EnabledOrDefault() {
		resolvedV6, resolvedV6By, err := resolveDynIP6Value(cfg.IPv6.DynIP6, cfg.IPv6.TestURLs6, 0)
		if err != nil {
			logging.Warnf("dynIp6 auto resolve failed, continuing without a server IPv6: %v", err)
		} else if resolvedV6 != "" {
			if b, ok := ed2k.ParsePublicIPv6(resolvedV6); ok {
				serverIPv6 = b[:]
				if resolvedV6By != "" {
					logging.Infof("dynIp6 resolved: %s (via=%s)", resolvedV6, resolvedV6By)
				} else {
					logging.Infof("server public IPv6: %s", resolvedV6)
				}
			} else {
				logging.Warnf("dynIp6 value %q is not a usable public IPv6, ignoring", resolvedV6)
			}
		}
	}

	storageCfg := cfg.StorageEngineConfig()
	storageCfg.Manticore.Recreate = reindexManticore
	storageCfg.KeepOnline = inherited
	// The predecessor serves from the same database until the takeover commits, and
	// waits only handoff.DefaultTimeouts.Ready for this process to boot: schema
	// migrations run after takeOver below, not in Init.
	storageCfg.DeferMigrations = inherited
	engine, err := storage.NewEngine(storageCfg)
	if err != nil {
		return fmt.Errorf("storage engine create failed: %w", err)
	}
	if err := engine.Init(); err != nil {
		return fmt.Errorf("storage init failed: %w", err)
	}
	defer func() {
		if err := engine.Close(); err != nil {
			logging.Warnf("storage close error: %v", err)
		}
	}()

	// Restore the persisted index before anything can serve it, and start the
	// writer. The stopper is deferred after engine.Close() was registered above, so
	// LIFO unwinding flushes the final snapshot while the engine is still alive.
	if cfg.Storage.Snapshot.Enabled {
		snapshotPath := cfg.StorageSnapshotPath()
		// A successor gets the live index from its predecessor instead, sources and
		// all, which the file does not have.
		if loader, ok := engine.(*storage.MemoryEngine); ok && !inherited {
			stats, err := loader.LoadSnapshot(snapshotPath)
			switch {
			case err != nil:
				// Not fatal. A corrupt or half-written snapshot must not stop the
				// server from booting; it starts empty and rebuilds from re-offers.
				logging.Warnf("storage snapshot: cannot read %s, starting with an empty index: %v",
					snapshotPath, err)
			case stats.Files > 0:
				logging.Infof("storage snapshot: restored %d file(s) from %s in %s "+
					"(%d source(s) and %d client(s) in the file were not restored: they are offline after a restart)",
					stats.Files, snapshotPath, stats.Took.Round(time.Millisecond), stats.Sources, stats.Clients)
			default:
				// Covers both a first start with no file yet and a snapshot that
				// held nothing, which are the same thing from here.
				logging.Infof("storage snapshot: no usable snapshot at %s, starting with an empty index",
					snapshotPath)
			}
		}
		stopSnapshot := storage.StartSnapshot(
			engine,
			snapshotPath,
			time.Duration(cfg.Storage.Snapshot.IntervalMinutes)*time.Minute,
			cfg.Storage.Snapshot.Compress,
		)
		// After a handover the successor writes the snapshots; a final one from here
		// would replace its newer file with this process's last state.
		defer func() {
			if !handedOff.Load() {
				stopSnapshot()
			}
		}()
	}

	seedServers(engine, cfg.Servers)

	// Debug-only: pre-populate the engine with dummy peers and files so the search /
	// source-list paths can be exercised without live clients. Off by default; a
	// failure here is never fatal — it is a development aid, not part of serving.
	if cfg.Debug.SeedFixtures {
		if err := seedDebugFixtures(engine, cfg.Debug.FixturesFile); err != nil {
			logging.Warnf("debug fixtures: %v", err)
		}
	}

	if cfg.Storage.Cleanup.Enabled {
		keepZeroSourceFiles := cfg.Storage.Cleanup.KeepZeroSourceFilesOrDefault()
		stopStorageCleanup := storage.StartCleanup(
			engine,
			time.Duration(cfg.Storage.Cleanup.IntervalMinutes)*time.Minute,
			time.Duration(cfg.Storage.Cleanup.StaleAfterHours)*time.Hour,
			storage.CleanupOptions{
				KeepZeroSourceFiles: keepZeroSourceFiles,
				ZeroSourceFileAge:   time.Duration(cfg.Storage.Cleanup.ZeroSourceFileHoursOrDefault()) * time.Hour,
				BatchSize:           cfg.Storage.Cleanup.BatchSize,
			},
		)
		defer stopStorageCleanup()
		logging.Infof("storage cleanup enabled: every %dm, stale after %dh, keepZeroSourceFiles=%t for %dh (0 = forever)",
			cfg.Storage.Cleanup.IntervalMinutes, cfg.Storage.Cleanup.StaleAfterHours, keepZeroSourceFiles,
			cfg.Storage.Cleanup.ZeroSourceFileHoursOrDefault())
	}

	dualStack := cfg.IPv6.EnabledOrDefault()
	tcpCfg, udpCfg := serverListenConfigs(cfg)
	// A successor binds everything closed and opens it once its predecessor has let
	// go; a handover closes tcpGate on the way out. See docs/server-handoff.md.
	tcpGate, udpGate := ed2k.NewGate(!inherited), ed2k.NewGate(!inherited)
	tcpCfg.Gate, udpCfg.Gate = tcpGate, udpGate

	// Torrent/Usenet/Kad/web rows from the catalogue daemons. Built before the runtime so the
	// FlagMetaSearch bit reaches both advertised flag words; attached and started
	// below, before the listeners bind. See docs/meta-search.md.
	var metaSearcher *meta.Searcher
	if cfg.MetaSearch.AnyEnabled() {
		metaSearcher = meta.New(cfg.MetaSearch, cfg.MetaAPI.MaxMetafileBytes)
	}

	// The address clients are told to reach us on. cfg.Address is the *bind*
	// address and defaults to 0.0.0.0, which IPv4ToInt32LE encodes as 0 — so
	// OP_SERVERIDENT advertised server IP 0.0.0.0 to everyone. The UDP path
	// already falls back to DynIP; this gives the TCP ident path the same.
	advertisedIP := firstRoutableIP(cfg.Address, cfg.DynIP)
	if advertisedIP == "" {
		logging.Warnf("advertised server IP unresolved: address=%q dynIp=%q, clients will receive serverIP=0.0.0.0",
			cfg.Address, cfg.DynIP)
	} else if advertisedIP != cfg.Address {
		logging.Infof("advertising server IP %s (address=%q is not routable)", advertisedIP, cfg.Address)
	}
	// With a wildcard bind the kernel picks the IPv4 source of what the server sends
	// first (gossip, PR_NAT forwards): the route's preferred address, which on a host
	// running several servers on their own IPs is one of the others'. Peers key servers
	// by source IP, so they would file us as that server. Replies already leave from
	// the address they arrived on.
	// The same IPv4, or the bind address when it is one, is what outbound dials leave
	// from and the only local IPv4 the HTTP and gRPC listeners serve (internal/netbind).
	ownV4 := ownIPv4(cfg.Address, advertisedIP, localInterfaceIPs())
	netbind.PinIPv4(ownV4)
	if ownV4 != nil {
		logging.Infof("net: outbound connections leave from %s; meta api and server link listeners ignore other local IPv4s", netbind.Source())
	}
	udpCfg.SourceIPv4 = udpSourceIPv4(cfg.Address, ownV4)
	// Same address pins the listeners: what arrives on another local IPv4 belongs to
	// another server and is dropped (ed2k.ForeignLocalIPv4).
	tcpCfg.PinIPv4 = udpCfg.SourceIPv4
	if udpCfg.SourceIPv4 != nil {
		logging.Infof("udp: IPv4 sends leave from %s; tcp/udp ignore other local IPv4s", udpCfg.SourceIPv4)
	}

	// Hash lists and keywords: which files are refused on publish and withheld when
	// serving. Built before the services below, which serve the file store too and
	// are handed it through the filter.
	contentFilter, err := buildContentFilter(ctx, cfg)
	if err != nil {
		return fmt.Errorf("content filter: %w", err)
	}
	if contentFilter.Idle() {
		logging.Infof("content filter: disabled")
	}
	servedFiles := withFilter(engine, contentFilter)

	// The server-to-server search service, built before the runtime: in gossip
	// mode the UDP description reply advertises it. See docs/server-search.md.
	serverSearch, err := buildServerSearch(cfg, servedFiles, advertisedIP)
	if err != nil {
		return fmt.Errorf("server search: %w", err)
	}

	// The client-facing Meta API, built before the runtime for the same reason:
	// OP_SERVERIDENT advertises it. Its listeners start below. It comes after the
	// server search, whose files its own search can answer with. See
	// docs/meta-api.md.
	metaAPI, err := buildMetaAPI(ctx, cfg, engine, servedFiles, contentFilter, metaSearcher, serverSearch.peerSearcher(), advertisedIP)
	if err != nil {
		return fmt.Errorf("meta api: %w", err)
	}
	registerMemoryCaches(memGuard, metaSearcher, metaAPI, serverSearch)

	// The ed3k index node, built before the runtime for the same reason: both
	// OP_SERVERIDENT and the description reply advertise its link. Its socket is
	// bound here; it starts with the other services below. See
	// docs/ed3k-index-node.md.
	ed3kNode, err := buildEd3k(ctx, cfg, engine, advertisedIP, serverIPv6, contentFilter)
	if err != nil {
		return fmt.Errorf("ed3k: %w", err)
	}
	defer ed3kNode.closeUnstarted()

	serverHash := ed2k.MD5([]byte(fmt.Sprintf("%s%d", serverIdentitySeed(advertisedIP, cfg.Address), cfg.TCP.Port)))

	udpSecret, err := loadUDPSecret(cfg)
	if err != nil {
		return err
	}

	// Everything the runtime configs need beyond the config file. Computed once here and
	// reused unchanged by a config reload.
	derived := bootDerived{
		advertisedIP: advertisedIP,
		serverIPv6:   serverIPv6,
		serverHash:   serverHash,
		udpSecret:    udpSecret,
		metaSearch:   metaSearcher != nil,
		metaAPI:      metaAPI.advertisement(),
		serverSearch: serverSearch.advertisement(),
		ed3k:         ed3kNode.advertisement(),
	}
	runtimeTCP, runtimeUDP := buildRuntimeConfigs(cfg, derived)
	// The ed3k bridge, when on, adds ed3k nodes to the sources the runtime serves.
	runtime := ed2k.NewServerRuntime(runtimeTCP, runtimeUDP, ed3kNode.wrapSources(engine))
	defer runtime.DrainDisconnects(5 * time.Second)
	ed3kNode.attach(runtime)

	// Attached only when there is one: a nil *Filter stored in the interface would
	// not compare equal to nil.
	if contentFilter != nil {
		defer contentFilter.FlushBans()
		runtime.SetContentFilter(contentFilter)
	}
	memGuard.Register("ed2kPendingResults", func() memguard.Shedder { return runtime.PendingResultsCache() })
	memGuard.Register("ed2kReadCache", func() memguard.Shedder { return runtime.ReadCacheShedder() })
	// Spam detection observes offers; it needs no other filter.
	var spamDetector *spamfilter.Detector
	if cfg.Filter.Spam.Enabled {
		spamDetector = spamfilter.New()
		defer spamDetector.Close()
		// A whitelisted file is one the operator has looked at: it is not listed again.
		spamDetector.SetExempt(contentFilter.Whitelisted)
		spamDetector.SetScoring(cfg.Filter.Spam.EnableScore)
		if cfg.Filter.Spam.EnableLog {
			if err := spamDetector.SetLog(cfg.SpamLogPath(), cfg.Filter.Spam.LogRotate.Options()); err != nil {
				logging.Errorf("spam detection: verdict log %s not opened, verdicts are listed only: %v", cfg.SpamLogPath(), err)
			}
		}
		runtime.SetSpamObserver(spamObserver{detector: spamDetector})
	}
	// The scheduled hash-list updater. Its credential is derived from the udp secret
	// and the reference IP (by default this server's own), hence after the secret
	// is loaded and dynIp is resolved.
	filterUpdater, err := buildFilterUpdater(cfg, udpSecret, func() {
		if err := contentFilter.Reload(); err != nil {
			logging.Errorf("content filter: reload after update failed: %v", err)
		}
	})
	if err != nil {
		return fmt.Errorf("content filter update: %w", err)
	}
	if filterUpdater != nil {
		go filterUpdater.Run(ctx)
		reference, _ := filterReferenceIP(cfg)
		logging.Infof("content filter update: enabled, every %dh, access key derived against %s",
			cfg.Filter.Update.IntervalHours, reference)
	}

	// Access filters: ipfilter.dat ranges and MaxMind country blocking. A blocked address
	// is dropped before any wire parsing on both transports.
	//
	// A missing ipfilter file is fatal — the operator named it, and silently serving
	// everyone they meant to block is the wrong failure mode. A missing GeoIP database is
	// not: it depends on a download from a third party, so it degrades to "no country
	// matching" and says so in the log. See docs/access-filters.md.
	accessFilter, err := netfilter.New(ctx, netfilter.Config{
		IPFilterEnabled:       cfg.Filter.IPFilter.Enabled,
		IPFilterFile:          cfg.IPFilterPath(),
		IPFilterMinLevel:      cfg.Filter.IPFilter.MinLevel,
		IPFilterReloadMinutes: cfg.Filter.IPFilter.ReloadMinutes,
		GeoIPEnabled:          cfg.Filter.GeoIP.Enabled,
		GeoIPDatabase:         cfg.GeoIPDatabasePath(),
		BlockedCountries:      cfg.Filter.GeoIP.BlockedCountries,
		Account:               maxmindAccount(cfg.Filter.GeoIP),
		UpdateDays:            cfg.Filter.GeoIP.UpdateDays,
	})
	if err != nil {
		return fmt.Errorf("access filter: %w", err)
	}
	if accessFilter != nil {
		defer accessFilter.Close()
		runtime.SetAccessFilter(accessFilter)
		accessFilter.OnChange(func() { runtime.CloseBlockedSessions() })
		ed3kNode.setAccessFilter(func(addr netip.Addr) bool {
			blocked, _ := accessFilter.Blocked(net.IP(addr.AsSlice()))
			return blocked
		})
	} else {
		logging.Infof("access filters: disabled")
	}

	// The gossip peer table is attached here, before any listener binds, so no client is
	// accepted unrecorded. Its sockets and timers start further down, once the main UDP
	// socket the outbound loop sends from exists. A config reload attaches and detaches
	// the handler later, with the listeners live.
	gossipHandler := buildGossipHandler(cfg, advertisedIP, serverIPv6)
	if gossipHandler != nil {
		runtime.SetGossipHandler(gossipHandler)
	}

	// Same ordering rule as the gossip handler: the searcher is read without a lock by
	// every search, so it is attached before any listener binds.
	//
	// Other servers' files reach a search the same way, through the one searcher the
	// runtime holds, so the two are combined when both are on.
	var rowSearcher ed2k.MetaSearcher
	if metaSearcher != nil {
		rowSearcher = metaSearcher
	}
	if serverSearch != nil {
		rowSearcher = newCombinedSearcher(rowSearcher, serverSearch.searcher)
	}
	if rowSearcher != nil {
		runtime.SetMetaSearcher(rowSearcher, cfg.MetaSearch.AdvertiseToLegacyClientsOrDefault())
	}
	if metaSearcher != nil {
		warnMetaTokens(cfg.MetaSearch)
		stopMeta := metaSearcher.Start(ctx)
		defer stopMeta()
		logging.Infof("meta search enabled: networks=%v advertiseToLegacyClients=%t cache=%t",
			metaSearcher.Networks(), cfg.MetaSearch.AdvertiseToLegacyClientsOrDefault(), cfg.MetaSearch.Cache.Enabled)
	}

	// Offsets added to the counts in OP_SERVERSTATUS and OP_GLOBSERVSTATRES. Local-only
	// config; absent means the real counts are advertised.
	runtime.SetStatsBoost(statsBoostFromConfig(cfg))
	warnStatsBoost(cfg)

	startTime := time.Now()
	if metaAPI != nil {
		metaAPI.setStatus(runtime, startTime)
	}
	if serverSearch != nil {
		warnServerSearch(cfg)
		serverSearch.attach(runtime, accessFilter)
	}

	// Local admin status dashboard. Default on and bound to loopback; a bind
	// failure is fatal because the operator asked for it. Static server facts are
	// captured once; the live counters come from a snapshot read per request.
	var adminSrv *admin.Server
	var views *adminViews
	if cfg.Admin.EnabledOrDefault() {
		// Daily GitHub release check; Info() is nil-receiver safe, so a disabled
		// checker simply leaves the dashboard without an update hint.
		var updateChecker *admin.UpdateChecker
		if cfg.Admin.CheckUpdatesOrDefault() {
			updateChecker = admin.NewUpdateChecker(ed2k.ENodeVersionStr)
			defer updateChecker.Start(ctx)()
		}
		adminSrv = admin.New(
			admin.Config{BindIP: cfg.Admin.BindIP, Port: cfg.Admin.Port, Username: cfg.Admin.Username, Password: cfg.Admin.Password, Pprof: cfg.Admin.PprofOrDefault()},
			buildAdminStatic(cfg, derived),
			func() admin.LiveStats {
				clients, files := runtime.Counts()
				// GossipStats() and accessFilter.Stats() both return zero values when the
				// subsystem is off, so neither needs a branch. Read through the runtime
				// because a config reload can replace the gossip handler.
				gossip := runtime.GossipStats()
				blockedIP, blockedGeo := accessFilter.Stats()
				metaCacheEntries, metaStats := adminMetaStats(metaSearcher)
				var countsError, countsStaleSince string
				if since, err := runtime.CountsFailure(); err != nil {
					countsError = err.Error()
					countsStaleSince = since.Format(time.RFC3339)
				}
				return admin.LiveStats{
					Clients:          clients,
					Files:            files,
					CountsError:      countsError,
					CountsStaleSince: countsStaleSince,
					StorageAlerts:    storageAlerts(cfg.Storage.Manticore, engine),
					LowIDs:           int(runtime.LowIDs.Count()),
					// What a client is actually sent, not Storage.ServersCount(): the latter
					// counts only configured peers and reads 0 for everything gossip learns.
					Servers:                   runtime.AdvertisedServerCount(),
					UptimeSeconds:             int64(time.Since(startTime).Seconds()),
					Time:                      time.Now().Format(time.RFC3339),
					GossipKnown:               gossip.Known,
					GossipVerified:            gossip.Verified,
					GossipParked:              gossip.Parked,
					GossipAdmitted:            gossip.Admitted,
					GossipRejectedBad:         gossip.RejectedBad,
					GossipRejectedSelf:        gossip.RejectedSelf,
					GossipRejectedClient:      gossip.RejectedPeer,
					GossipRejectedFull:        gossip.RejectedFull,
					GossipRejectedUnsolicited: gossip.RejectedUnsolicited,
					GossipRejectedPlaintext:   gossip.RejectedPlaintext,
					FilterBlockedIP:           blockedIP,
					FilterBlockedGeo:          blockedGeo,
					ContentFilter:             contentFilterStats(contentFilter, filterUpdater),
					// Files stays the eD2K count; this is what clients are sent.
					AdvertisedFiles:  runtime.AdvertisedFiles(),
					MetaCacheEntries: metaCacheEntries,
					Meta:             metaStats,
					MetaAPI:          metaAPI.adminStats(),
					ServerSearch:     serverSearch.adminStats(),
					Ed3k:             ed3kNode.adminStats(),
					Update:           updateChecker.Info(),
				}
			},
		)
		if metaAPI != nil && metaAPI.accounts != nil {
			adminSrv.SetAccounts(accountAdmin{svc: metaAPI.accounts})
		}
		// The tabs beyond Status. They read the boot config until the reloader, which
		// owns the effective one, exists.
		views = &adminViews{
			runtime: runtime, engine: engine, served: servedFiles,
			access: accessFilter, content: contentFilter, updater: filterUpdater,
			spam:       spamDetector,
			configPath: absConfigPath(configPath),
			config:     func() config.Config { return cfg },
			memGuard:   memGuard,
		}
		adminSrv.SetViews(views)
		go runtime.RunStats(ctx)
	} else {
		logging.Infof("admin dashboard: disabled")
	}

	var auxStops []func()
	defer func() {
		for i := len(auxStops) - 1; i >= 0; i-- {
			auxStops[i]()
		}
	}()
	startAuxiliary := func() error {
		if metaAPI != nil {
			stopMetaAPI, err := metaAPI.start(ctx)
			if err != nil {
				return fmt.Errorf("meta api: %w", err)
			}
			auxStops = append(auxStops, stopMetaAPI)
		}
		stopEd3k, err := ed3kNode.start(ctx)
		if err != nil {
			return fmt.Errorf("ed3k: %w", err)
		}
		auxStops = append(auxStops, stopEd3k)
		if serverSearch != nil {
			stopServerSearch, err := serverSearch.start(ctx)
			if err != nil {
				return fmt.Errorf("server search: %w", err)
			}
			auxStops = append(auxStops, stopServerSearch)
		}
		if adminSrv != nil {
			if err := adminSrv.Start(); err != nil {
				return fmt.Errorf("admin dashboard failed to bind %s:%d: %w", cfg.Admin.BindIP, cfg.Admin.Port, err)
			}
			auxStops = append(auxStops, func() { _ = adminSrv.Close() })
			logging.Infof("admin dashboard: http://%s:%d/", adminDisplayHost(cfg.Admin.BindIP), cfg.Admin.Port)
			if !adminBindIsLoopback(cfg.Admin.BindIP) && cfg.Admin.Username == "" {
				logging.Warnf("admin dashboard bound to %s without admin.username/password: off-box clients see the status page only", cfg.Admin.BindIP)
			}
		}
		return nil
	}
	if !inherited {
		if err := startAuxiliary(); err != nil {
			return err
		}
	}

	// Share one active connection counter and live MaxConnections lookup across
	// both plain and obfuscated TCP listeners so MaxConnections is enforced globally
	// and tracks config reloads.
	tcpCfg.ActiveConns = runtime.ActiveTCPConns()
	tcpCfg.MaxConnectionsFunc = func() int { return int(runtime.UDPConfig().MaxConnections) }

	// Obfuscation is enabled on the *plaintext* listener too, which is what eserver does:
	// its portTCPOBF defaults to the value of `port`, so obfuscated TCP shares the
	// plaintext socket and is detected from the first bytes on the wire. Running the real
	// binary, `print` reports portTCPOBF=4661 against port=4661, and eMule agrees —
	// srchybrid/UDPSocket.cpp:394 falls back to nTCPObfuscationPort = pServer->GetPort().
	//
	// Additive, not a behaviour change for existing clients: handleBytes sniffs the first
	// byte with IsProtocol and falls through to normal parsing for a plaintext frame (the
	// H4 fix), so a plaintext login on this port still works exactly as before. The
	// separate tcp.portObfuscated listener stays bound for clients pinned to it.
	logSocketLimits(tcpCfg.MaxConnections, cfg.TCP.MaxDialBacksOrDefault())
	ln, err := ed2k.RunTCPServer(tcpCfg, runtime.TCPHandler(cfg.SupportCrypt))
	if err != nil {
		return fmt.Errorf("tcp server failed: %w", err)
	}
	defer ln.Close()
	logging.Infof("listening: tcp %s:%d (obfuscation accepted: %t)", tcpCfg.Address, tcpCfg.Port, cfg.SupportCrypt)
	if links := ed2kServerLinks(advertisedIP, serverIPv6, cfg.TCP.Port); len(links) > 0 {
		// The link format has no name field (srchybrid/ED2KLink.cpp rejects anything but
		// "/" after the port); clients learn the name from OP_SERVERIDENT after connecting.
		for _, link := range links {
			logging.Infof("ed2k server link (%s): %s", cfg.Name, link)
		}
	} else {
		logging.Warnf("ed2k server link: unavailable, no public address known (set address or dynIp)")
	}

	udpMainHandler := runtime.UDPHandler(false)
	if cfg.NAT.Enabled {
		natTTL := time.Duration(cfg.NAT.RegistrationTTLSeconds) * time.Second
		natHandler := ed2k.NewNATTraversalHandler(natTTL)
		natHandler.ConfigureRegisterEndpointFromConfig(cfg.DynIP, cfg.Address, cfg.UDP.Port)
		natHandler.SetRegisterEndpointForLocalPort(cfg.NAT.Port, cfg.UDP.Port)
		// Dual-stack hole-punching: enabled when v6 is up and natTraversal.ipv6 is on.
		// serverIPv6 (resolved above) is the endpoint returned in the v6 REGISTER ack.
		if dualStack && cfg.NAT.IPv6OrDefault() {
			natHandler.SetIPv6Enabled(true)
			if len(serverIPv6) == 16 {
				natHandler.SetRegisterEndpointV6(serverIPv6)
			}
		}
		if cfg.SupportCrypt && cfg.UDP.PortObfuscated != 0 {
			natHandler.SetRegisterEndpointForLocalPort(cfg.UDP.PortObfuscated, cfg.UDP.PortObfuscated)
		}
		// Clients are told the gossip port as portUDPOBF (see advertisedUDPObfPort), and that
		// socket runs the same obfuscated handler, so a registration can arrive there too.
		if cfg.Gossip.EnabledOrDefault() && cfg.UDP.PortGossip != 0 && cfg.UDP.PortGossip != cfg.UDP.PortObfuscated {
			natHandler.SetRegisterEndpointForLocalPort(cfg.UDP.PortGossip, cfg.UDP.PortGossip)
		}
		// SetNATHandler binds PR_NAT to clients logged in here (REGISTER and SYNC2).
		runtime.SetNATHandler(natHandler)
		effectiveIP := cfg.DynIP
		if effectiveIP == "" {
			effectiveIP = cfg.Address
		}
		if effectiveIP == "" || effectiveIP == "0.0.0.0" {
			logging.Warnf("nat register endpoint unresolved: dynIp=%q address=%q, clients may receive serverIP=0.0.0.0", cfg.DynIP, cfg.Address)
		}
		cleanupInterval := natTTL / 2
		if cleanupInterval < 5*time.Second {
			cleanupInterval = 5 * time.Second
		} else if cleanupInterval > time.Minute {
			cleanupInterval = time.Minute
		}
		stopCleanup := natHandler.StartCleanup(cleanupInterval)
		defer stopCleanup()

		natConn, err := ed2k.RunUDPServer(ed2k.UDPServerConfig{
			Address: cfg.Address,
			Port:    cfg.NAT.Port,
			// Bind the dual-stack wildcard when IPv6 is enabled, matching the main
			// UDP/TCP listeners; otherwise the NAT socket stays IPv4-only while the
			// rest of the server serves both families.
			DualStack:  dualStack,
			Gate:       udpGate,
			SourceIPv4: udpCfg.SourceIPv4,
		}, udpMainHandler)
		if err != nil {
			return fmt.Errorf("nat traversal udp server failed: %w", err)
		}
		defer natConn.Close()
		logging.Infof("listening: nat-udp %s:%d", cfg.Address, cfg.NAT.Port)
	}

	udpConn, err := ed2k.RunUDPServer(udpCfg, udpMainHandler)
	if err != nil {
		return fmt.Errorf("udp server failed: %w", err)
	}
	defer udpConn.Close()
	logging.Infof("listening: udp %s:%d", udpCfg.Address, udpCfg.Port)

	// obfUDPConn is the tcp+12 obfuscated socket, kept in scope because gossip sends from
	// it (see the gossip block below).
	var obfUDPConn *net.UDPConn
	if cfg.SupportCrypt {
		tcpCryptCfg := tcpCfg
		tcpCryptCfg.Port = cfg.TCP.PortObfuscated
		udpCryptCfg := udpCfg
		udpCryptCfg.Port = cfg.UDP.PortObfuscated

		lnCrypt, err := ed2k.RunTCPServer(tcpCryptCfg, runtime.TCPHandler(true))
		if err != nil {
			return fmt.Errorf("obfuscated tcp server failed: %w", err)
		}
		defer lnCrypt.Close()
		logging.Infof("listening: tcp-obfuscated %s:%d", tcpCryptCfg.Address, tcpCryptCfg.Port)

		udpConnCrypt, err := ed2k.RunUDPServer(udpCryptCfg, runtime.UDPHandler(true))
		if err != nil {
			return fmt.Errorf("obfuscated udp server failed: %w", err)
		}
		defer udpConnCrypt.Close()
		obfUDPConn = udpConnCrypt
		logging.Infof("listening: udp-obfuscated %s:%d", udpCryptCfg.Address, udpCryptCfg.Port)
	}

	// Server-to-server gossip sends from a socket of its own at udp.portGossip, tcp+14 by
	// default, which is also the portUDPOBF we advertise. Two of eserver's rules decide
	// that: the source port of our obfuscated frames must equal the portUDPOBF we advertise
	// ("continue because portUDPobf(%d) != sin_port(%d)"), and it decrypts a reply arriving
	// from a peer's tcp+12 with the crypt-ping challenge rather than the ServerKey, so a
	// name:desc reply sent from the tcp+12 socket above is dropped and we are not counted
	// as working. See config.setDefaults and docs/server-gossip.md §1.
	//
	// The tcp+12 socket is shared instead only when the operator sets udp.portGossip to
	// udp.portObfuscated. Replies to a peer server are then keyed on the challenge of its
	// last crypt-ping, which is the key eserver expects from that port (ReplyKeyFor).
	//
	// The handler itself was attached to the runtime before any listener bound (see
	// buildGossipHandler above); only the sockets and timers start here, in
	// reloader.startGossipIO, which a config reload that turns gossip on runs again.
	reload := &reloader{
		ctx:          ctx,
		path:         configPath,
		bootFile:     bootFileCfg,
		boot:         cfg,
		applied:      cfg,
		derived:      derived,
		runtime:      runtime,
		engine:       engine,
		content:      contentFilter,
		adminSrv:     adminSrv,
		metaSearcher: metaSearcher,
		memGuard:     memGuard,
		udpCfg:       udpCfg,
		mainConn:     udpConn,
		obfConn:      obfUDPConn,
		gossip:       gossipHandler,
		stopLoops:    func() {},
	}
	defer reload.close()
	if gossipHandler != nil {
		if err := reload.startGossipIO(cfg); err != nil {
			return err
		}
	}
	if adminSrv != nil {
		adminSrv.SetReloader(reload.Reload)
		views.setConfig(reload.effective)
	}

	var handoffMu sync.Mutex
	deps := handoffDeps{
		runtime:    runtime,
		engine:     engine,
		tcpGate:    tcpGate,
		udpGate:    udpGate,
		cancel:     cancel,
		handedOff:  &handedOff,
		handoffMu:  &handoffMu,
		startAux:   startAuxiliary,
		pidFile:    cfg.PIDFilePath(),
		configPath: configPath,
		boot:       bootFileCfg,
	}
	if inherited {
		if err := takeOver(deps); err != nil {
			return err
		}
		// The predecessor has let go: what Init deferred may reshape tables now.
		go storage.RunDeferredMigrations(ctx, engine)
		// systemd follows the service to this process; see docs/server-handoff.md.
		sdNotify(fmt.Sprintf("MAINPID=%d\nREADY=1", os.Getpid()))
	} else {
		sdNotify("READY=1")
	}
	// SIGUSR2 and SIGHUP are handled before the pid file names this process: whoever
	// finds the pid may signal it at once, and unhandled, a signal terminates the process.
	watchHandoff(ctx, deps)
	watchReopen(ctx, spamDetector.ReopenLog)
	if err := writePIDFile(deps.pidFile); err != nil {
		logging.Warnf("pid file %s not written: %v", deps.pidFile, err)
	}
	// A refusal left by an earlier process is not this one's.
	_ = os.Remove(handoffStatusPath(deps.pidFile))
	defer func() {
		if !handedOff.Load() {
			removePIDFile(deps.pidFile)
		}
	}()

	<-ctx.Done()
	// Serialize shutdown against an in-flight SIGUSR2 handover so SIGTERM waits
	// for the handover to commit or abort before defers close listeners/storage.
	handoffMu.Lock()
	handoffMu.Unlock()
	if handedOff.Load() {
		logging.Infof("handed over to the new process, stopping")
		return nil
	}
	logging.Infof("shutdown signal received, stopping")
	return nil
}

// buildGossipHandler creates the peer table and seeds it, or returns nil when gossip is
// disabled.
//
// Separate from startGossipLoops: at boot it is called before any listener binds, so
// every accepted client is recorded from the first connection, while the loops cannot
// start that early because phase 1 sends from the main UDP socket, which does not exist
// yet. A config reload that turns gossip on calls it with the listeners live.
//
// Seeding order mirrors eserver's: a persisted server.met wins, and the configured seeds
// are the fallback for when that file is absent or empty. eserver documents
// seedIP/seedPort as "used if no serverList.met file is present (or if it's empty)" for
// the same reason — once a mesh is known, the operator's original bootstrap list is stale.
func buildGossipHandler(cfg config.Config, advertisedIP string, serverIPv6 []byte) *ed2k.GossipHandler {
	if !cfg.Gossip.EnabledOrDefault() {
		logging.Infof("gossip: disabled, OP_SERVERLIST is served from the static servers list")
		return nil
	}

	seeds := ed2k.GossipSeedsFromServers(configSeedsToServers(cfg.GossipSeeds()))
	from := "config"
	if cfg.Gossip.PersistOrDefault() {
		metPath := cfg.ServerMetPath()
		persisted, err := ed2k.ReadServerMet(metPath)
		if err != nil {
			// Not fatal. A corrupt or half-written peer file must not stop the server from
			// booting — the configured seeds are a perfectly good starting point, and the
			// next persistence tick overwrites the bad file.
			logging.Warnf("gossip: cannot read %s, falling back to the configured seeds: %v", metPath, err)
		} else if len(persisted) > 0 {
			converted := make([]ed2k.PeerAddr, 0, len(persisted))
			for _, e := range persisted {
				converted = append(converted, ed2k.PeerAddr{IP: e.IP, Port: e.Port})
			}
			seeds, from = converted, metPath
		}
	}

	gossipCfg := buildGossipConfig(cfg, advertisedIP, serverIPv6)

	handler := ed2k.NewGossipHandler(gossipCfg, seeds)
	// Register every address a peer could observe us on, so an echoed self-entry is
	// recognised as us even when it is not the advertised IP — on a multi-homed or NATed
	// host those differ, and re-ingesting the observed one is what recreates phantom
	// self-entries.
	handler.AddLocalIP(gossipCfg.SelfIPv4)
	handler.AddLocalIP(gossipCfg.SelfIPv6)
	for _, ip := range localInterfaceIPs() {
		handler.AddLocalIP(ip)
	}
	logging.Infof("gossip: %d seed(s) from %s, interval %ds, maxServers %d, allowPrivatePeers=%t",
		len(seeds), from, cfg.Gossip.IntervalSeconds, cfg.Gossip.MaxServers, cfg.Gossip.AllowPrivatePeers)
	return handler
}

// startGossipLoops starts the per-seed round loop and the server.met persistence timer,
// and returns a function that halts both. Touches only the handler, which carries its own
// lock, so it is safe to call after the listeners are accepting.
func startGossipLoops(
	ctx context.Context,
	cfg config.Config,
	handler *ed2k.GossipHandler,
	mainConn, gossipConn *net.UDPConn,
	sourceIPv4 net.IP,
) func() {
	clientCfg := ed2k.GossipClientConfig{
		MainPort:   cfg.UDP.Port,
		GossipPort: cfg.UDP.PortGossip,
		Interval:   time.Duration(cfg.Gossip.IntervalSeconds) * time.Second,
	}
	// Wrapped so frames leave from the advertised addresses (IPv6 via SelfIPv6, IPv4
	// via sourceIPv4); assigned only when bound, because a nil conn stored in the
	// interface would no longer compare nil.
	if conn := ed2k.NewUDPSourceConn(mainConn, sourceIPv4); conn != nil {
		clientCfg.Main = conn
	}
	if conn := ed2k.NewUDPSourceConn(gossipConn, sourceIPv4); conn != nil {
		clientCfg.Gossip = conn
	}
	stopClient := handler.StartGossipClient(clientCfg)

	stopPersist := func() {}
	if cfg.Gossip.PersistOrDefault() {
		stopPersist = startServerMetPersistence(ctx, cfg.ServerMetPath(),
			time.Duration(cfg.Gossip.PersistIntervalSeconds)*time.Second, handler)
	}
	return func() {
		stopClient()
		stopPersist()
	}
}

// startServerMetPersistence writes the verified peer table on a timer, and once more on
// shutdown so a clean stop does not lose up to a full interval of learned peers.
func startServerMetPersistence(ctx context.Context, path string, every time.Duration, handler *ed2k.GossipHandler) func() {
	if every <= 0 {
		every = 225 * time.Second
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		write := func() {
			entries := handler.VerifiedEntries()
			if len(entries) == 0 {
				// Nothing verified yet. Deliberately not written: truncating a good file to
				// zero entries because this boot has not finished its first handshake would
				// throw away the mesh the file exists to preserve.
				return
			}
			if err := ed2k.WriteServerMet(path, entries); err != nil {
				logging.Warnf("gossip: cannot write %s: %v", path, err)
				return
			}
			logging.Debugf("gossip: wrote %d verified peer(s) to %s", len(entries), path)
		}
		for {
			select {
			case <-ticker.C:
				write()
			case <-ctx.Done():
				write()
				return
			case <-done:
				write()
				return
			}
		}
	}()
	// The stopper blocks until the final write has actually finished. Signalling and
	// returning would let main's remaining defers run and the process exit while
	// WriteServerMet is still writing — a small file usually wins that race, but
	// "usually" is the whole problem: the losing case silently drops a shutdown flush
	// and leaves a temp file behind. Same shape as storage.StartSnapshot's stopper.
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
		<-finished
	}
}

// advertisedUDPObfPort is the portUDPOBF value published at offset 32 of the extended
// OP_GLOBSERVSTATRES.
//
// It must be the port gossip actually sends its obfuscated frames from, because a peer
// checks our source port against this advertised value and skips us when the two disagree
// — eserver logs exactly that: "continue because portUDPobf(%d) != sin_port(%d)". That
// port is udp.portGossip, tcp+14 by default as on Lugdunum, for the reason given in
// config.setDefaults: eserver decrypts a reply from this port with our ServerKey and one
// from tcp+12 with the crypt-ping challenge.
//
// Clients read the same field, so they are told this port as well; the gossip socket runs
// the obfuscated client handler, and tcp+12 stays bound for the bootstrap crypt-ping.
//
// With gossip off it is the client obfuscated port, or 0 when supportCrypt is off and
// nothing listens there. The gossip socket is bound either way.
func advertisedUDPObfPort(cfg config.Config) uint16 {
	if cfg.Gossip.EnabledOrDefault() && cfg.UDP.PortGossip != 0 {
		return cfg.UDP.PortGossip
	}
	if !cfg.SupportCrypt {
		return 0
	}
	return cfg.UDP.PortObfuscated
}

// advertisedTCPObfPort is the obfuscated TCP port told to clients and servers: 0 when
// supportCrypt is off, because the listener is then not bound. Some clients take any
// nonzero port as an offer without looking at the flags.
func advertisedTCPObfPort(cfg config.Config) uint16 {
	if !cfg.SupportCrypt {
		return 0
	}
	return cfg.TCP.PortObfuscated
}

// maxmindAccount converts the configured credentials, or nil when either half is
// missing. Nil means "use only an existing local database and never contact MaxMind",
// which is also what an operator gets by leaving both keys empty.
func maxmindAccount(cfg config.GeoIPConfig) *netfilter.WebServiceAccount {
	if !cfg.HasCredentials() {
		return nil
	}
	return &netfilter.WebServiceAccount{AccountID: cfg.AccountID, LicenseKey: cfg.LicenseKey}
}

// configSeedsToServers adapts config entries to the storage.Server shape
// GossipSeedsFromServers takes, so the config and server.met paths share one filter.
func configSeedsToServers(entries []config.ServerEntry) []storage.Server {
	out := make([]storage.Server, 0, len(entries))
	for _, e := range entries {
		out = append(out, storage.Server{IP: e.IP, Port: e.Port})
	}
	return out
}

// localInterfaceIPs enumerates this host's addresses, used only for gossip
// self-rejection. Failure is silent: the advertised IP is already registered, so this is
// a widening of the check rather than the check itself.
func localInterfaceIPs() []net.IP {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil {
			out = append(out, ipnet.IP)
		}
	}
	return out
}

func startBackgroundProcess(args []string) (int, error) {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), backgroundEnvKey+"=1")

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer devNull.Close()

	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	setDaemonSysProcAttr(cmd)

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	return cmd.Process.Pid, nil
}

func filterDaemonArgs(args []string) []string {
	filtered := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-daemon" {
			continue
		}
		if arg == "--daemon" {
			continue
		}
		if arg == "-daemon=true" || arg == "--daemon=true" {
			continue
		}
		if arg == "-daemon=false" || arg == "--daemon=false" {
			continue
		}
		filtered = append(filtered, arg)
	}
	return filtered
}

// firstRoutableIP returns the first candidate that is a usable advertised IPv4
// address, or "" when none is. The result fills the uint32 server-IP field of
// OP_SERVERIDENT, so only a specified IPv4 literal qualifies: the wildcard tells a
// client nothing, and an IPv6 bind such as "::" has no 32-bit form at all — it
// used to be picked here ahead of dynIp and made every OP_SERVERIDENT fail to
// build. The server's own IPv6 is advertised separately, via dynIp6.
func firstRoutableIP(candidates ...string) string {
	for _, c := range candidates {
		ip := net.ParseIP(c)
		if ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
			return ip.To4().String()
		}
	}
	return ""
}

// serverIdentitySeed picks what the server hash is derived from.
//
// Deriving it from cfg.Address alone meant every deployment that did not set
// `address` computed MD5("0.0.0.0" + port) — the same hash everywhere, so
// servers were not distinguishable by identity at all. The hostname is used when
// no routable IP is known: unlike a random value it is stable across restarts,
// so an unconfigured server keeps one identity instead of presenting a new one
// after every boot.
//
// Two cases it does not cover, neither worth extra machinery: two unconfigured
// servers on the same host and port would still collide (they cannot both bind
// that port anyway), and renaming the machine changes the identity once. Setting
// `address` or `dynIp` is the real fix.
func serverIdentitySeed(advertisedIP, configuredAddress string) string {
	if advertisedIP != "" {
		return advertisedIP
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		logging.Infof("server hash derived from hostname %q: no routable address configured", host)
		return host
	}
	return configuredAddress
}

// seedServers loads the configured peer servers into storage so OP_SERVERLIST can
// advertise them. This is the only caller of Engine.AddServer outside tests — the
// list was permanently empty before. Both an IPv4 and a public IPv6 address are
// accepted (the wire builder advertises the latter in the trailing v6 block); an
// entry classified as neither is skipped with a warning rather than aborting, so
// one typo cannot silence the whole list. Empty config (the default) seeds nothing.
func seedServers(store storage.Engine, entries []config.ServerEntry) {
	// The engines deduplicate on their own, so this set exists only to name the
	// offending entry: an operator who listed a peer twice should be told which one
	// was dropped rather than left to notice a count that does not match the file.
	seen := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if _, _, fam := ed2k.ClassifyServerIP(e.IP); fam == 0 {
			logging.Warnf("skipping server list entry %q:%d: not a valid IPv4 or public IPv6", e.IP, e.Port)
			continue
		}
		server := storage.Server{IP: e.IP, Port: e.Port}
		key := storage.ServerAddrKey(server)
		if _, dup := seen[key]; dup {
			logging.Warnf("duplicate server list entry %q:%d ignored", e.IP, e.Port)
			continue
		}
		seen[key] = struct{}{}
		store.AddServer(server)
	}
	if n := store.ServersCount(); n > 0 {
		logging.Infof("advertising %d server(s) in OP_SERVERLIST", n)
	}
}

// absConfigPath is the config file's full path for display. A path that cannot be
// resolved is shown as given.
func absConfigPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	return abs
}

// adminDisplayHost turns a bind address into a host usable in a browseable URL.
// The wildcards (empty, 0.0.0.0, ::) are not browseable, so they map to localhost;
// an IPv6 literal is bracketed so the resulting URL is valid.
func adminDisplayHost(bindIP string) string {
	switch bindIP {
	case "", "0.0.0.0", "::", "[::]":
		return "localhost"
	}
	if ip := net.ParseIP(bindIP); ip != nil && ip.To4() == nil {
		return "[" + bindIP + "]"
	}
	return bindIP
}

// adminBindIsLoopback reports whether the dashboard bind stays on this machine.
// A non-loopback bind (a wildcard or a routable address) exposes an unauthenticated
// page off-box, which warrants a warning.
func adminBindIsLoopback(bindIP string) bool {
	if ip := net.ParseIP(bindIP); ip != nil {
		return ip.IsLoopback()
	}
	// Not an IP literal: only the empty default (resolved to 127.0.0.1 elsewhere)
	// and "localhost" are loopback; any other hostname is treated as exposed.
	return bindIP == "" || bindIP == "localhost"
}

// warnMetaTokens flags an enabled daemon on a non-loopback address with no token. The
// daemon refuses to start that way, so the likely cause is a token left out of this
// server's config — every call would then fail as unauthenticated.
func warnMetaTokens(c config.MetaSearchConfig) {
	for _, n := range []struct {
		name string
		cfg  config.MetaNetworkConfig
	}{{meta.NetworkTorrent, c.Torrent}, {meta.NetworkUsenet, c.Usenet}, {meta.NetworkKad, c.Kad}, {meta.NetworkWeb, c.Web}} {
		if !n.cfg.Enabled || n.cfg.Token != "" {
			continue
		}
		u, err := url.Parse(n.cfg.URL)
		if err != nil {
			continue
		}
		if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback()) {
			continue
		}
		logging.Warnf("metaSearch.%s.url %s is not loopback but no token is set; the daemon will refuse every call",
			n.name, n.cfg.URL)
	}
}

// adminMetaStats maps the meta searcher's figures to the dashboard's own type, which
// keeps package admin free of a meta import. With meta search off it returns an empty
// list, so the page hides the section.
func adminMetaStats(s *meta.Searcher) (cacheEntries int, out []admin.MetaNetworkStats) {
	out = []admin.MetaNetworkStats{}
	if s == nil {
		return 0, out
	}
	for _, st := range s.Stats() {
		infoAt, liveOKAt, seenSince := "", "", ""
		if !st.NetworkUsersSeenSince.IsZero() {
			seenSince = st.NetworkUsersSeenSince.UTC().Format(time.RFC3339)
		}
		if !st.InfoAt.IsZero() {
			infoAt = st.InfoAt.Format(time.RFC3339)
		}
		if !st.LiveOKAt.IsZero() {
			liveOKAt = st.LiveOKAt.UTC().Format(time.RFC3339)
		}
		out = append(out, admin.MetaNetworkStats{
			Network:             st.Network,
			URL:                 st.URL,
			LiveSearch:          st.LiveSearch,
			FeedEnabled:         st.FeedEnabled,
			CountInServerStatus: st.CountInServerStatus,
			Reachable:           st.Reachable,
			LastError:           st.LastError,
			InfoAt:              infoAt,
			Down:                st.Down,
			StatsStale:          st.StatsStale,
			LiveOKAt:            liveOKAt,
			Daemon:              st.Daemon,
			Version:             st.Version,
			SearchAvailable:     st.SearchAvailable,
			Catalogued:          st.Catalogued,
			Published:           st.Published,
			Files:               st.Files,
			LastSeq:             st.LastSeq,

			NetworkUsers:             st.NetworkUsers,
			NetworkUsersExperimental: st.NetworkUsersExperimental,
			NetworkFiles:             st.NetworkFiles,

			NetworkUsersSeen:       st.NetworkUsersSeen,
			NetworkUsersSeenDay:    st.NetworkUsersSeenDay,
			NetworkUsersSeenWindow: uint64(st.NetworkUsersSeenWindow / time.Second),
			NetworkUsersSeenSince:  seenSince,

			FeedReleases:     st.FeedReleases,
			FeedRows:         st.FeedRows,
			FeedCursor:       st.FeedCursor,
			FeedCaughtUp:     st.FeedCaughtUp,
			SearchesTCP:      st.SearchesTCP,
			SearchesUDP:      st.SearchesUDP,
			RowsServed:       st.RowsServed,
			RowsDownloaded:   st.RowsDownloaded,
			LiveCalls:        st.LiveCalls,
			LiveErrors:       st.LiveErrors,
			LiveTimeouts:     st.LiveTimeouts,
			CacheHits:        st.CacheHits,
			CacheMisses:      st.CacheMisses,
			UDPSkipped:       st.UDPSkipped,
			SkippedExcluded:  st.SkippedExcluded,
			CatalogCalls:     st.CatalogCalls,
			CatalogErrors:    st.CatalogErrors,
			CatalogCacheHits: st.CatalogCacheHits,

			RowsFromCache:      st.RowsFromCache,
			DroppedInvalid:     st.DroppedInvalid,
			DroppedNoMatch:     st.DroppedNoMatch,
			DroppedCap:         st.DroppedCap,
			DroppedUnavailable: st.DroppedUnavailable,
			DroppedDuplicate:   st.DroppedDuplicate,
			DroppedNativeOnly:  st.DroppedNativeOnly,
			DroppedExcluded:    st.DroppedExcluded,

			ClientFetches:        st.ClientFetches,
			ClientFetchers:       st.ClientFetchers,
			ClientFetchersCapped: st.ClientFetchersCapped,

			Counted: st.Counted,
		})
	}
	return s.CacheEntries(), out
}

// ed2kServerLinks returns the ed2k://|server|...|/ links clients paste to add this
// server, in the format srchybrid/ED2KLink.cpp writes. The IPv4 link works in every
// eMule; the bracketed IPv6 link only in clients that parse it (eMuleQt ED2KLink.cpp).
// An unknown IPv4 (no routable address or dynIp) or IPv6 yields no link for it.
func ed2kServerLinks(advertisedIP string, serverIPv6 []byte, port uint16) []string {
	var links []string
	if ip := net.ParseIP(advertisedIP); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
		links = append(links, fmt.Sprintf("ed2k://|server|%s|%d|/", ip.To4(), port))
	}
	if len(serverIPv6) == net.IPv6len {
		links = append(links, fmt.Sprintf("ed2k://|server|[%s]|%d|/", net.IP(serverIPv6), port))
	}
	return links
}

// ipv6String renders a 16-byte IPv6 address, or "" when none was resolved.
func ipv6String(b []byte) string {
	if len(b) != net.IPv6len {
		return ""
	}
	return net.IP(b).String()
}

// loadUDPSecret returns the secret client UDP obfuscation keys are derived from. A
// configured udp.serverKey is honoured as before, so the keys clients already hold
// stay valid, but it is 32 bits and was shipped as the same public value everywhere.
// Without one, a 128-bit secret is generated on first start and kept in the data dir.
func loadUDPSecret(cfg config.Config) ([]byte, error) {
	if cfg.UDP.ServerKey != 0 {
		logging.Warnf("udp.serverKey is a 32-bit secret anyone can brute-force from one observed key; remove it to use a generated %s", cfg.UDPSecretPath())
		return ed2k.LegacyUDPSecret(cfg.UDP.ServerKey), nil
	}
	secret, err := ed2k.LoadOrCreateUDPSecret(cfg.UDPSecretPath())
	if err != nil {
		return nil, fmt.Errorf("udp secret: %w", err)
	}
	return secret, nil
}

// udpSourceIPv4 is the IPv4 source for the listeners' own sends: own, the server's
// own IPv4 (ownIPv4), when the bind is a wildcard (a bound socket already sends from
// its address) and the platform can pin it. nil keeps the kernel's choice.
func udpSourceIPv4(bindAddress string, own net.IP) net.IP {
	if !ed2k.IPv4SourcePinning {
		return nil
	}
	if bind := net.ParseIP(bindAddress); bindAddress != "" && (bind == nil || !bind.IsUnspecified()) {
		return nil
	}
	return own
}

// ownIPv4 is the server's own IPv4: the bind address when it is an IPv4, otherwise,
// on a wildcard bind, the advertised IP when a local interface holds it (behind 1:1
// NAT it is not ours to send from). Loopback never counts: it reaches nothing off the
// host. nil when there is none.
func ownIPv4(bindAddress, advertisedIP string, local []net.IP) net.IP {
	if bindAddress != "" {
		bind := net.ParseIP(bindAddress)
		if bind == nil {
			return nil
		}
		if !bind.IsUnspecified() {
			if v4 := bind.To4(); v4 != nil && !v4.IsLoopback() {
				return v4
			}
			return nil
		}
	}
	ip := net.ParseIP(advertisedIP).To4()
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return nil
	}
	for _, l := range local {
		if l.Equal(ip) {
			return ip
		}
	}
	logging.Infof("net: advertised IP %s is not on a local interface, the kernel picks the IPv4 source", ip)
	return nil
}
