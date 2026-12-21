package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"enode/admin"
	"enode/config"
	"enode/contentfilter"
	"enode/ed2k"
	"enode/logging"
	"enode/memguard"
	"enode/netfilter"
	"enode/spamfilter"
	"enode/storage"
)

// memStatsTTL is how long the Runtime tab's memory figures are reused. Reading them
// stops the world briefly, and the page polls every few seconds.
const memStatsTTL = 10 * time.Second

// lowIDCeiling is the first client ID that is an IPv4 address rather than a LowID.
const lowIDCeiling = 0x1000000

// recentLogRows is how many warnings and errors the Health tab shows.
const recentLogRows = 100

// spamFileRows is how many scored files the Spam tab shows, highest score first.
const spamFileRows = 500

// adminViews adapts the running server to the dashboard's Views, so the admin package
// keeps no dependency on ed2k, storage or config. Every filter may be nil: the nil
// receivers answer as "off".
type adminViews struct {
	runtime *ed2k.ServerRuntime
	engine  storage.Engine
	// served is the file store as other servers may see it: without what the content
	// filter withholds.
	served  storage.Engine
	access  *netfilter.Filter
	content *contentfilter.Filter
	updater *contentfilter.Updater
	// spam is the spam detector, or nil when filter.spam is off.
	spam *spamfilter.Detector
	// memGuard is the memory guard, shown on the Runtime tab.
	memGuard *memguard.Guard

	// configPath is the absolute path of the config file the server was started with.
	configPath string

	// mu guards config, which the reloader replaces once it exists, and the cached
	// memory figures.
	mu       sync.Mutex
	config   func() config.Config
	mem      goruntime.MemStats
	memTaken time.Time
}

var _ admin.Views = (*adminViews)(nil)

// setConfig replaces the source of the effective configuration.
func (v *adminViews) setConfig(get func() config.Config) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.config = get
}

func (v *adminViews) Features() admin.Features {
	info := v.access.Info()
	return admin.Features{
		Bans:         !v.content.Idle(),
		Bots:         v.runtime.UDPConfig().BotDetection.Enabled,
		Spam:         v.spam != nil,
		SpamLists:    v.spam != nil && v.content.LocalListsEnabled(),
		FilterReload: info.IPFilterEnabled || info.GeoIPEnabled || len(v.content.Lists()) > 0,
		FilterUpdate: v.updater != nil,
	}
}

func (v *adminViews) Clients() []admin.ClientRow {
	now := time.Now()
	clients := v.runtime.ClientSnapshot()
	rows := make([]admin.ClientRow, 0, len(clients))
	for _, c := range clients {
		row := admin.ClientRow{
			Hash:             hex.EncodeToString(c.Hash[:]),
			IP:               c.IP.String(),
			Port:             c.Port,
			ID:               c.ID,
			LowID:            c.LowID,
			Country:          v.access.Country(c.IP),
			Software:         c.Software,
			Nick:             c.Nick,
			Files:            v.engine.OfferedCount(storage.ClientInfo{StoreID: c.StoreID, Hash: c.Hash[:]}),
			IPv6Capable:      c.IPv6Capable,
			ConnectedSeconds: int64(now.Sub(c.ConnectedAt).Seconds()),
		}
		if c.IPv6 != nil {
			row.IPv6 = c.IPv6.String()
		}
		if udpPort, seen, ok := v.runtime.ClientUDPPort(c.IP); ok {
			row.UDPPort = udpPort
			row.UDPPortAgeSeconds = int64(now.Sub(seen).Seconds())
		}
		rows = append(rows, row)
	}
	return rows
}

func (v *adminViews) DisconnectClient(hash string) error {
	raw, err := parseHash(hash)
	if err != nil {
		return err
	}
	if !v.runtime.DisconnectClient(raw) {
		return admin.ErrNotFound
	}
	return nil
}

func (v *adminViews) Files(q admin.FileQuery) (admin.FilePage, error) {
	if q.Search != "" {
		files := v.served.FindBySearch(&storage.SearchExpr{Kind: storage.SearchText, Text: q.Search})
		if len(files) > q.Limit {
			files = files[:q.Limit]
		}
		return admin.FilePage{Rows: fileRows(files)}, nil
	}
	var cursor []byte
	if q.Cursor != "" {
		var err error
		if cursor, err = base64.RawURLEncoding.DecodeString(q.Cursor); err != nil {
			return admin.FilePage{}, errors.New("invalid cursor")
		}
	}
	files, next, err := v.served.BrowseFiles(cursor, q.Limit)
	if errors.Is(err, storage.ErrBrowseCursor) {
		return admin.FilePage{}, errors.New("the file index changed under this page; start again from the first")
	}
	if err != nil {
		return admin.FilePage{}, err
	}
	page := admin.FilePage{Rows: fileRows(files)}
	if next != nil {
		page.Next = base64.RawURLEncoding.EncodeToString(next)
	}
	return page, nil
}

func (v *adminViews) FileSources(hash string) ([]admin.SourceRow, error) {
	raw, err := parseHash(hash)
	if err != nil {
		return nil, err
	}
	// A withheld file has no sources to show, as for any other reader of the store.
	if v.content.Withheld(raw, "") {
		return nil, nil
	}
	sources := v.engine.GetSourcesByHash(raw)
	rows := make([]admin.SourceRow, 0, len(sources))
	for _, s := range sources {
		row := admin.SourceRow{Port: s.Port, LowID: s.ID < lowIDCeiling, Software: v.runtime.ClientSoftware(s.UserHash)}
		if row.LowID {
			row.IP = fmt.Sprintf("LowID %d", s.ID)
		} else {
			row.IP = net.IPv4(byte(s.ID), byte(s.ID>>8), byte(s.ID>>16), byte(s.ID>>24)).String()
		}
		if len(s.IPv6) == net.IPv6len {
			row.IPv6 = net.IP(s.IPv6).String()
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (v *adminViews) Peers() admin.PeersView {
	peers := v.runtime.GossipPeers()
	view := admin.PeersView{
		GossipEnabled: v.runtime.GossipEnabled(),
		Gossip:        make([]admin.PeerRow, 0, len(peers)),
		Static:        []admin.ServerRow{},
	}
	for _, p := range peers {
		view.Gossip = append(view.Gossip, admin.PeerRow{
			IP:           p.IP,
			Port:         p.Port,
			Country:      v.access.Country(net.ParseIP(p.IP)),
			Name:         p.Name,
			Desc:         p.Desc,
			State:        p.State,
			Parked:       p.Parked,
			Users:        p.Users,
			Files:        p.Files,
			Failures:     p.Failures,
			Referer:      p.Referer,
			ServerSearch: p.ServerSearch,
			LastSeen:     admin.FormatTime(p.LastSeen),
			LastVerified: admin.FormatTime(p.LastVerified),
		})
	}
	for _, s := range v.engine.ServersAll() {
		view.Static = append(view.Static, admin.ServerRow{IP: s.IP, Port: s.Port})
	}
	return view
}

func (v *adminViews) AddServer(ip string, port uint16) error {
	if _, _, fam := ed2k.ClassifyServerIP(ip); fam == 0 {
		return fmt.Errorf("%s is not a valid IPv4 or public IPv6 address", ip)
	}
	v.engine.AddServer(storage.Server{IP: ip, Port: port})
	return nil
}

func (v *adminViews) RemoveServer(ip string, port uint16) error {
	if !v.engine.RemoveServer(storage.Server{IP: ip, Port: port}) {
		return admin.ErrNotFound
	}
	return nil
}

func (v *adminViews) Filter() admin.FilterView {
	info := v.access.Info()
	blockedIP, blockedGeo := v.access.Stats()
	view := admin.FilterView{
		IPFilter: admin.IPFilterInfo{
			Enabled: info.IPFilterEnabled, File: info.IPFilterFile,
			Parsed: info.Parsed, Blocking: info.Blocking, Merged: info.Merged, Skipped: info.Skipped,
			Blocked: blockedIP,
		},
		GeoIP: admin.GeoIPInfo{
			Enabled: info.GeoIPEnabled, Database: info.GeoIPDatabase,
			Loaded: info.GeoIPLoaded, BlockedCountries: info.BlockedCountries, Blocked: blockedGeo,
		},
		Content: contentFilterStats(v.content, v.updater),
		Files:   v.dataFiles(),
	}
	if info.IPFilterEnabled {
		view.IPFilter.LoadedAt = admin.FormatTime(info.IPFilterLoaded)
	}
	return view
}

func (v *adminViews) ReloadFilter() error {
	return errors.Join(v.access.Reload(), v.content.Reload())
}

func (v *adminViews) UpdateFilter(ctx context.Context) ([]admin.FilterUpdateRow, error) {
	if v.updater == nil {
		return nil, admin.ErrUnavailable
	}
	results := v.updater.UpdateAll(ctx)
	rows := make([]admin.FilterUpdateRow, 0, len(results))
	for _, res := range results {
		row := admin.FilterUpdateRow{Name: res.Name, Entries: res.Entries, Previous: res.Previous}
		if res.Err != nil {
			row.Error = res.Err.Error()
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (v *adminViews) Bans() ([]admin.BanRow, error) {
	if v.content == nil {
		return nil, admin.ErrUnavailable
	}
	now := time.Now()
	bans := v.content.Bans()
	rows := make([]admin.BanRow, 0, len(bans))
	for _, b := range bans {
		rows = append(rows, admin.BanRow{
			Key: b.Key, Reason: b.Reason, Until: admin.FormatTime(b.Until), RemainingSeconds: int64(b.Until.Sub(now).Seconds()),
		})
	}
	return rows, nil
}

func (v *adminViews) AddBan(key string, minutes int, reason string) error {
	if v.content == nil {
		return admin.ErrUnavailable
	}
	return v.content.BanKey(key, time.Duration(minutes)*time.Minute, reason)
}

func (v *adminViews) RemoveBan(key string) error {
	if v.content == nil {
		return admin.ErrUnavailable
	}
	removed, err := v.content.Unban(key)
	if err != nil {
		return err
	}
	if !removed {
		return admin.ErrNotFound
	}
	return nil
}

func (v *adminViews) Bots() []admin.BotRow {
	bots := v.runtime.Bots()
	rows := make([]admin.BotRow, 0, len(bots))
	for _, b := range bots {
		rows = append(rows, admin.BotRow{
			Source:           b.Source,
			Country:          v.access.Country(net.ParseIP(b.Source)),
			Detections:       b.Detections,
			QueriesPerMinute: b.QueriesPerMinute,
			IntervalStddevMs: b.IntervalStddevMs,
			Reason:           b.Reason,
			FirstSeen:        admin.FormatTime(b.FirstSeen),
			LastSeen:         admin.FormatTime(b.LastSeen),
		})
	}
	return rows
}

func (v *adminViews) Spam() admin.SpamView {
	st := v.spam.Stats()
	view := admin.SpamView{Scoring: v.spam.Scoring(), Assessed: st.Assessed, Caution: st.Caution, Suspect: st.Suspect, Spam: st.Spam}
	for _, f := range v.spam.Files(spamFileRows) {
		view.Files = append(view.Files, admin.SpamFileRow{
			Hash: f.Hash, Name: f.Name, Size: f.Size,
			Score: f.Verdict.Score, Band: f.Verdict.Band.String(), Reasons: spamReasons(f.Verdict.Reasons),
			Offers: f.Offers, FirstSeen: admin.FormatTime(f.FirstSeen), LastSeen: admin.FormatTime(f.LastSeen),
		})
	}
	for _, p := range v.spam.Publishers() {
		view.Publishers = append(view.Publishers, admin.SpamPublisherRow{
			UserHash: p.UserHash, Address: p.Address, Country: v.access.Country(net.ParseIP(p.Address)),
			Files: p.Files, Reasons: spamReasons(p.Reasons),
			FirstSeen: admin.FormatTime(p.FirstSeen), LastSeen: admin.FormatTime(p.LastSeen),
		})
	}
	return view
}

func (v *adminViews) SpamDecide(hash, list string) error {
	if v.spam == nil || !v.content.LocalListsEnabled() {
		return admin.ErrUnavailable
	}
	raw, err := hex.DecodeString(hash)
	if err != nil || len(raw) != contentfilter.HashSize {
		return errors.New("file hash must be 32 hex digits")
	}
	// The name the file was listed under goes into the list as its comment.
	det, _ := v.spam.File(raw)
	if err := v.content.AddLocal(contentfilter.LocalList(list), raw, det.Name); err != nil {
		return err
	}
	v.spam.Decide(raw, list)
	return nil
}

func (v *adminViews) Blocks() []admin.BlockRow {
	blockedIP, blockedGeo := v.access.Stats()
	rt := v.runtime.BlockStats()
	content := v.content.Stats()
	return []admin.BlockRow{
		{Reason: "IP filter", Count: uint64(blockedIP), What: "connections and datagrams from a blocked address range"},
		{Reason: "Country filter", Count: uint64(blockedGeo), What: "connections and datagrams from a blocked country"},
		{Reason: "Connections per address", Count: rt.ConnLimit, What: "TCP connections over tcp.maxConnectionsPerIP"},
		{Reason: "UDP rate limit", Count: rt.RateLimited, What: "UDP searches and source requests over udp.rateLimitPerIPPerMinute"},
		{Reason: "Banned login", Count: rt.BannedLogins, What: "logins from a banned user hash or address"},
		{Reason: "Database unavailable", Count: rt.StorageLogins, What: "logins refused while storage.guard held the database circuit open"},
		{Reason: "Database busy", Count: rt.StorageBusyLogins, What: "logins refused because no database slot came free within storage.guard.slotWaitMs"},
		{Reason: "Dial-back shed", Count: rt.DialBackShed, What: "dial-backs not run over tcp.maxDialBacks: the login got a LowID untested, a recheck or IPv6 address stayed as it was"},
		{Reason: "Offer over hard limit", Count: rt.HardLimit, What: "OP_OFFERFILES packets declaring files.hardLimit records or more; the client is disconnected"},
		{Reason: "Offer over v1 batch", Count: rt.OfferOverBatch, What: "OFFERFILES v1 packets declaring more than files.offerFilesV1.batchMax records; not indexed, the client stays connected"},
		{Reason: "Offer paced (v1)", Count: rt.OfferPaced, What: "OFFERFILES v1 packets that arrived early and were held until due (observed, not blocked)"},
		{Reason: "Ban list file", Count: uint64(content.RefusedBanlist), What: "offered files on the hash ban list"},
		{Reason: "Filter list file", Count: uint64(content.RefusedFilter), What: "offered files on the hash filter list"},
		{Reason: "Keyword", Count: uint64(content.RefusedKeyword), What: "offered files whose name matches filter.keywords"},
		{Reason: "Withheld when serving", Count: uint64(content.WithheldServed), What: "result rows and source requests for a filtered file"},
		{Reason: "Blocked search", Count: uint64(content.BlockedQueries), What: "searches whose own terms match filter.keywords"},
		{Reason: "Bot detected", Count: rt.Bots, What: "times an address was listed as an automated querier (observed, not blocked)"},
		{Reason: "Hole punch coordinated", Count: rt.HolePunchSent, What: "OP_LOWID_HOLEPUNCH_INFO sent to two LowID clients, resends included (observed, not blocked)"},
		{Reason: "Hole punch refused", Count: rt.HolePunchRefused, What: "OP_LOWID_HOLEPUNCH_FAIL sent: target gone, HighID, or without a usable UDP endpoint"},
		{Reason: "IPv6 callback forwarded", Count: rt.IPv6CallbackForwarded, What: "OP_IPV6_CALLBACKREQUESTED sent to an opted-in LowID target (observed, not blocked)"},
		{Reason: "IPv6 callback refused", Count: ipv6CallbackRefusedTotal(rt), What: ipv6CallbackRefusedWhat(rt)},
	}
}

// ipv6CallbackRefusedTotal sums the refused OP_IPV6_CALLBACK_REQUEST over every reason.
func ipv6CallbackRefusedTotal(rt ed2k.BlockStats) uint64 {
	var n uint64
	for _, c := range rt.IPv6CallbackRefused {
		n += c
	}
	return n
}

// ipv6CallbackRefusedWhat explains the refused OP_IPV6_CALLBACK_REQUEST row with its
// per-reason counts, named as ed2k-server's counters are.
func ipv6CallbackRefusedWhat(rt ed2k.BlockStats) string {
	names := [...]string{
		ed2k.IPv6CallbackRefusedNotOffered:           "not offered",
		ed2k.IPv6CallbackRefusedRequesterHighID:      "requester HighID",
		ed2k.IPv6CallbackRefusedRequesterNotVerified: "unverified",
		ed2k.IPv6CallbackRefusedSelfTarget:           "self",
		ed2k.IPv6CallbackRefusedTargetGone:           "target gone",
		ed2k.IPv6CallbackRefusedTargetNotOptedIn:     "target not opted in",
		ed2k.IPv6CallbackRefusedTargetUnreachable:    "target unreachable",
		ed2k.IPv6CallbackRefusedRateLimited:          "rate limited",
	}
	parts := make([]string, 0, len(names))
	for i, name := range names {
		if name != "" {
			parts = append(parts, fmt.Sprintf("%s %d", name, rt.IPv6CallbackRefused[i]))
		}
	}
	return "OP_IPV6_CALLBACK_REQUEST answered with OP_CALLBACK_FAIL: " + strings.Join(parts, ", ")
}

func (v *adminViews) Health() admin.HealthView {
	entries, total := logging.Recent(recentLogRows)
	view := admin.HealthView{Files: v.dataFiles(), LogTotal: total, Log: make([]admin.LogRow, 0, len(entries))}
	for _, e := range entries {
		view.Log = append(view.Log, admin.LogRow{Time: admin.FormatTime(e.Time), Level: e.Level.String(), Message: e.Message})
	}
	return view
}

func (v *adminViews) Runtime() admin.RuntimeView {
	mem, taken := v.memStats()
	cfg := v.cfg()
	_, files := v.runtime.Counts()
	view := admin.RuntimeView{
		GoVersion:    goruntime.Version(),
		NumCPU:       goruntime.NumCPU(),
		GoMaxProcs:   goruntime.GOMAXPROCS(0),
		Goroutines:   goruntime.NumGoroutine(),
		SampledAt:    admin.FormatTime(taken),
		HeapAlloc:    mem.HeapAlloc,
		HeapInUse:    mem.HeapInuse,
		HeapObjects:  mem.HeapObjects,
		Sys:          mem.Sys,
		NumGC:        mem.NumGC,
		GCPauseTotal: float64(mem.PauseTotalNs) / 1e6,
		Storage:      storageFacts(cfg, v.engine),
	}
	if mem.LastGC != 0 {
		view.LastGC = admin.FormatTime(time.Unix(0, int64(mem.LastGC)))
	}
	if files > 0 {
		view.BytesPerFile = mem.HeapAlloc / uint64(files)
	}
	if v.memGuard != nil {
		view.Memory = memoryGuardView(v.memGuard.Stats())
	}
	return view
}

func (v *adminViews) Config() (admin.ConfigView, error) {
	out, err := config.RedactedYAML(v.cfg())
	return admin.ConfigView{Path: v.configPath, YAML: string(out)}, err
}

// cfg is the configuration in effect now.
func (v *adminViews) cfg() config.Config {
	v.mu.Lock()
	get := v.config
	v.mu.Unlock()
	return get()
}

// memStats returns the Go memory figures, read at most once per memStatsTTL.
func (v *adminViews) memStats() (goruntime.MemStats, time.Time) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Since(v.memTaken) >= memStatsTTL {
		goruntime.ReadMemStats(&v.mem)
		v.memTaken = time.Now()
	}
	return v.mem, v.memTaken
}

// dataFiles lists the files the enabled filters read.
func (v *adminViews) dataFiles() []admin.DataFileRow {
	rows := []admin.DataFileRow{}
	info := v.access.Info()
	for _, f := range v.access.Files() {
		row := admin.DataFileRow{Name: f.Name, Path: f.Path, Exists: f.Exists, Size: f.Size, Entries: -1}
		if f.Exists {
			row.Modified = admin.FormatTime(f.Modified)
		}
		if f.Path == info.IPFilterFile && info.IPFilterEnabled {
			row.Entries = info.Merged
		}
		rows = append(rows, row)
	}
	for _, l := range v.content.Lists() {
		row := admin.DataFileRow{Name: l.Name, Path: l.Path, Exists: l.Exists, Size: l.Size, Entries: l.Entries}
		if l.Exists {
			row.Modified = admin.FormatTime(l.Modified)
		}
		rows = append(rows, row)
	}
	return rows
}

// storageFacts are the storage settings the Runtime tab lists, and the state of
// the Manticore index when there is one. Nothing here is a credential: the
// database addresses stay in the redacted config view.
func storageFacts(cfg config.Config, engine storage.Engine) []admin.KeyValue {
	onOff := func(on bool, detail string) string {
		if !on {
			return "off"
		}
		return detail
	}
	st := cfg.Storage
	facts := []admin.KeyValue{
		{Key: "Engine", Value: st.Engine},
		{Key: "Count cache", Value: fmt.Sprintf("%d s", st.CountCacheSecondsOrDefault())},
		{Key: "Cleanup", Value: onOff(st.Cleanup.Enabled, fmt.Sprintf("every %d min, stale after %d h, zero-source files kept: %t, for %d h (0 = forever)",
			st.Cleanup.IntervalMinutes, st.Cleanup.StaleAfterHours, st.Cleanup.KeepZeroSourceFilesOrDefault(), st.Cleanup.ZeroSourceFileHoursOrDefault()))},
		{Key: "Snapshot", Value: onOff(st.Snapshot.Enabled, fmt.Sprintf("every %d min to %s, compressed: %t",
			st.Snapshot.IntervalMinutes, cfg.StorageSnapshotPath(), st.Snapshot.Compress))},
		{Key: "Files per client", Value: fmt.Sprintf("soft limit %d, hard limit %d",
			cfg.Files.SoftLimitOrDefault(), cfg.Files.HardLimitOrDefault())},
		{Key: "OFFERFILES v1", Value: onOff(cfg.Files.OfferFilesV1.EnabledOrDefault(), fmt.Sprintf("%d files every %d ms",
			cfg.Files.OfferFilesV1.BatchMaxOrDefault(), cfg.Files.OfferFilesV1.MinIntervalMsOrDefault()))},
	}
	if g, ok := storage.UnwrapEngine(engine).(storage.GuardReporter); ok {
		facts = append(facts, admin.KeyValue{Key: "Database circuit", Value: guardFact(g.GuardStatus())})
	}
	return append(facts, manticoreFacts(st.Manticore, engine)...)
}

// manticoreFacts are the Runtime tab's Manticore rows: whether searches run on
// it, how full the index is and how the last pass went, and what went wrong.
func manticoreFacts(mc config.ManticoreConfig, engine storage.Engine) []admin.KeyValue {
	if !mc.Enabled {
		return []admin.KeyValue{{Key: "Manticore", Value: "off"}}
	}
	m, ok := engine.(*storage.ManticoreEngine)
	if !ok {
		return []admin.KeyValue{{Key: "Manticore", Value: "enabled, but inactive: it needs engine mysql or mongodb"}}
	}
	st := m.Status()
	var state string
	switch {
	case !st.Up:
		state = "unreachable, retrying every 30 s; " + manticoreDownSearches(mc)
	case st.Ready:
		state = "ready; searches run on Manticore"
	default:
		state = "connected, filling; until the first pass finishes, " + manticoreDownSearches(mc)
	}
	facts := []admin.KeyValue{{Key: "Manticore", Value: state}}
	if st.Up {
		docs := "unknown"
		if st.Documents >= 0 {
			docs = groupDigits(uint64(st.Documents))
		}
		facts = append(facts, admin.KeyValue{Key: "Manticore index",
			Value: fmt.Sprintf("table %s, %s document(s), %s written since start", st.Table, docs, groupDigits(st.Indexed))})
	}
	if st.Filling {
		took := time.Since(st.PassStarted)
		rate := float64(st.PassWritten) / max(took.Seconds(), 1)
		facts = append(facts, admin.KeyValue{Key: "Manticore pass running",
			Value: fmt.Sprintf("pass %d: %s source(s) in %s (%s/s), started %s", st.Pass, groupDigits(st.PassWritten),
				took.Round(time.Second), groupDigits(uint64(rate)), admin.FormatTime(st.PassStarted))})
	}
	if p := st.LastPass; p.Number != 0 {
		facts = append(facts, admin.KeyValue{Key: "Manticore last pass",
			Value: fmt.Sprintf("pass %d: wrote %s source(s), removed %s orphan(s) in %s, finished %s", p.Number,
				groupDigits(p.Written), groupDigits(uint64(max(p.Orphans, 0))), p.Took.Round(time.Second), admin.FormatTime(p.Finished))})
	}
	if st.Dropped > 0 || st.Failures > 0 || st.Unsupported > 0 || st.Dirty {
		facts = append(facts, admin.KeyValue{Key: "Manticore problems",
			Value: fmt.Sprintf("dropped %s write(s), %s failure(s), %s search(es) on the database as inexpressible, repair pending: %t",
				groupDigits(st.Dropped), groupDigits(st.Failures), groupDigits(st.Unsupported), st.Dirty)})
	}
	if st.LastError != "" {
		facts = append(facts, admin.KeyValue{Key: "Manticore last error",
			Value: admin.FormatTime(st.LastErrorAt) + ": " + st.LastError})
	}
	return append(facts, admin.KeyValue{Key: "Manticore search circuit", Value: guardFact(st.Guard)})
}

// guardFact describes a storage guard (docs/storage-guard.md) in one line.
func guardFact(g storage.GuardStatus) string {
	text := fmt.Sprintf("%s, %d pending, %d waiting, %s opened, %s refused, %s timed out, %s waited for a slot (%s in vain)",
		g.State, g.Pending, g.Waiting, groupDigits(g.Opened), groupDigits(g.Rejected), groupDigits(g.Timeouts),
		groupDigits(g.Waited), groupDigits(g.WaitTimeouts))
	if g.State != storage.GuardClosed {
		text += ", open since " + admin.FormatTime(g.OpenSince)
	}
	if g.LastError != "" {
		text += "; last failure: " + g.LastError
	}
	return text
}

func fileRows(files []storage.File) []admin.FileRow {
	rows := make([]admin.FileRow, 0, len(files))
	for _, f := range files {
		rows = append(rows, admin.FileRow{
			Hash: hex.EncodeToString(f.Hash), Name: f.Name, Size: f.Size, Type: f.Type,
			Sources: f.Sources, Completed: f.Completed,
		})
	}
	return rows
}

// parseHash decodes a 32-digit hex eD2K hash.
func parseHash(s string) ([]byte, error) {
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 16 {
		return nil, errors.New("a hash is 32 hex digits")
	}
	return raw, nil
}

// spamReasons renders reasons as "claimed_type_mismatch +15".
func spamReasons(reasons []spamfilter.ReasonPoints) []string {
	out := make([]string, 0, len(reasons))
	for _, r := range reasons {
		out = append(out, fmt.Sprintf("%s +%d", r.Reason, r.Points))
	}
	return out
}

// groupDigits writes n with a comma between each group of three digits.
func groupDigits(n uint64) string {
	digits := strconv.FormatUint(n, 10)
	var b strings.Builder
	for i, d := range digits {
		if i > 0 && (len(digits)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(d)
	}
	return b.String()
}

// storageAlerts lists the storage backends that are enabled but down, for the
// warning on the dashboard's Status tab: the database once its circuit opened
// (logins are refused then) and the Manticore index once it stopped answering or
// never answered since the start. It asks no backend anything, so it is cheap
// enough for every poll and cannot hang on a backend that is gone.
func storageAlerts(mc config.ManticoreConfig, engine storage.Engine) []admin.StorageAlert {
	var alerts []admin.StorageAlert
	if g, ok := storage.UnwrapEngine(engine).(storage.GuardReporter); ok {
		if st := g.GuardStatus(); st.State != storage.GuardClosed {
			alerts = append(alerts, admin.StorageAlert{Name: guardDisplayName(st.Name),
				Message: "not answering; logins are refused until it is back",
				Since:   alertTime(st.OpenSince), Error: st.LastError})
		}
	}
	if !mc.Enabled {
		return alerts
	}
	m, ok := engine.(*storage.ManticoreEngine)
	if !ok {
		return alerts
	}
	searches := manticoreDownSearches(mc)
	h := m.Health()
	switch {
	case !h.Up:
		alerts = append(alerts, admin.StorageAlert{Name: "Manticore",
			Message: "unreachable since the start, retrying every 30 s; " + searches,
			Error:   h.LastError})
	case h.Guard.State != storage.GuardClosed:
		lastError := h.Guard.LastError
		if lastError == "" {
			lastError = h.LastError
		}
		alerts = append(alerts, admin.StorageAlert{Name: "Manticore",
			Message: "not answering; " + searches,
			Since:   alertTime(h.Guard.OpenSince), Error: lastError})
	}
	return alerts
}

// manticoreDownSearches says where searches go while Manticore cannot take them.
func manticoreDownSearches(mc config.ManticoreConfig) string {
	if mc.FallbackToEngine {
		return "searches run on the database"
	}
	return "searches return no results (fallbackToEngine: false)"
}

// guardDisplayName turns a guard's name into the product name the operator knows.
func guardDisplayName(name string) string {
	switch name {
	case "mysql":
		return "MySQL"
	case "mongodb":
		return "MongoDB"
	case "manticore":
		return "Manticore"
	}
	return name
}

// alertTime formats t as RFC 3339, or "" for the zero time.
func alertTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}
