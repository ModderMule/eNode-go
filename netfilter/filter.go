package netfilter

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"time"

	"enode/logging"
)

// Config describes the access filter as it appears in enode.config.yaml. Both halves
// are independently optional; an all-disabled Config yields a Filter that blocks
// nothing and costs one nil check per packet.
type Config struct {
	// IPFilterEnabled gates the static range list.
	IPFilterEnabled bool
	// IPFilterFile is an eMule ipfilter.dat or eserver ipfilter.srv. Operator-supplied,
	// so it lives wherever the operator put it rather than under ./data.
	IPFilterFile string
	// IPFilterMinLevel blocks ranges whose level is strictly below it. Zero means
	// DefaultMinLevel. Note the inverted convention — see DefaultMinLevel.
	IPFilterMinLevel int
	// IPFilterReloadMinutes re-reads the file on a timer so an operator can update a
	// range list without a restart. Zero disables reloading.
	IPFilterReloadMinutes int

	// GeoIPEnabled gates country matching.
	GeoIPEnabled bool
	// GeoIPDatabase is the .mmdb path. Written by the downloader, so under ./data.
	GeoIPDatabase string
	// BlockedCountries is a deny-list of ISO 3166-1 alpha-2 codes.
	BlockedCountries []string
	// Account holds MaxMind credentials, or nil to use only an existing local file.
	Account *WebServiceAccount
	// UpdateDays is the refresh interval. Zero means DefaultUpdateDays.
	UpdateDays int
}

// Filter is the single seam the protocol layer consults. It answers from the static
// range list first, since that is a binary search over merged ranges, and only then
// pays for a GeoIP lookup.
//
// The IP filter is held in an atomic.Pointer rather than behind a mutex: reloads
// replace it wholesale, and the read path is the hottest thing in the server — every
// inbound datagram and every accepted connection. A nil *Filter blocks nothing, so
// callers need no branch when filtering is off.
type Filter struct {
	ipf atomic.Pointer[IPFilter]
	// ipfLoaded is when ipf was last replaced, in Unix nanoseconds.
	ipfLoaded atomic.Int64
	// ipfModNano and ipfSize track the file stat of the loaded ipfilter so
	// reloadIPFilterLoop detects in-place edits even when line counts stay equal.
	ipfModNano atomic.Int64
	ipfSize    atomic.Int64
	geo        *GeoIP
	cfg        Config
	// onChange is called after a list in use was replaced; see OnChange.
	onChange atomic.Pointer[func()]
	stats    struct {
		blockedIP  atomic.Int64
		blockedGeo atomic.Int64
	}
}

// New builds a Filter from config and starts whatever background work it needs: the
// ipfilter reload timer and the GeoIP download/refresh loop.
//
// A failure to load the ipfilter file is returned, because the operator explicitly
// named a file and silently allowing everything would be the wrong failure mode. A
// failure to obtain a GeoIP database is not: it is reported through the log and
// leaves country matching inactive, so an unreachable MaxMind cannot stop the server
// from booting. Both halves disabled returns (nil, nil) — the caller stores a nil
// *Filter and pays nothing.
func New(ctx context.Context, cfg Config) (*Filter, error) {
	if !cfg.IPFilterEnabled && !cfg.GeoIPEnabled {
		return nil, nil
	}
	f := &Filter{cfg: cfg}

	if cfg.IPFilterEnabled {
		ipf, err := LoadIPFilter(cfg.IPFilterFile, cfg.IPFilterMinLevel)
		if err != nil {
			return nil, err
		}
		f.storeIPFilter(ipf)
		logging.Infof("ipfilter: %s loaded, %d range(s) parsed, %d blocking, %d merged, %d line(s) skipped",
			cfg.IPFilterFile, ipf.Parsed, ipf.Blocking, ipf.Len(), ipf.Skipped)
		if cfg.IPFilterReloadMinutes > 0 {
			go f.reloadIPFilterLoop(ctx, time.Duration(cfg.IPFilterReloadMinutes)*time.Minute)
		}
	}

	if cfg.GeoIPEnabled {
		f.geo = NewGeoIP(cfg.GeoIPDatabase, cfg.BlockedCountries, cfg.Account, cfg.UpdateDays)
		f.geo.changed = f.changed
		if len(f.geo.denied) == 0 {
			logging.Warnf("geoip: enabled but filter.geoip.blockedCountries is empty; no address will be blocked by country")
		}
		f.geo.Start(ctx)
	}
	return f, nil
}

// Blocked reports whether a peer address is refused, with a reason for the log.
// Called before any wire parsing on both transports, so it must stay cheap: the
// common answer is "not blocked" and reaching it costs one binary search plus, when
// GeoIP is on, one mmdb lookup.
func (f *Filter) Blocked(ip net.IP) (bool, string) {
	if f == nil || ip == nil {
		return false, ""
	}
	if ipf := f.ipf.Load(); ipf != nil {
		if blocked, desc := ipf.Blocked(ip); blocked {
			f.stats.blockedIP.Add(1)
			return true, "ipfilter " + desc
		}
	}
	if blocked, desc := f.geo.Blocked(ip); blocked {
		f.stats.blockedGeo.Add(1)
		return true, "geoip " + desc
	}
	return false, ""
}

// OnChange has fn called whenever the range list or the country database was replaced
// by a newly read one, on the goroutine that read it. The server uses it to close the
// sessions of addresses that are blocked now.
func (f *Filter) OnChange(fn func()) {
	if f == nil {
		return
	}
	f.onChange.Store(&fn)
}

// Stats reports how many addresses each half has refused, for the admin surface.
func (f *Filter) Stats() (byIPFilter, byGeoIP int64) {
	if f == nil {
		return 0, 0
	}
	return f.stats.blockedIP.Load(), f.stats.blockedGeo.Load()
}

// Info is the admin view of the access filter: what each half has loaded.
type Info struct {
	IPFilterEnabled bool
	IPFilterFile    string
	// Parsed, Blocking, Merged and Skipped are the counts the load reported.
	Parsed   int
	Blocking int
	Merged   int
	Skipped  int
	// IPFilterLoaded is when the range list now in use was read.
	IPFilterLoaded time.Time

	GeoIPEnabled  bool
	GeoIPDatabase string
	// GeoIPLoaded reports whether a country database is open.
	GeoIPLoaded      bool
	BlockedCountries int
}

// FileInfo is one data file of the access filter as it is on disk.
type FileInfo struct {
	Name     string
	Path     string
	Exists   bool
	Size     int64
	Modified time.Time
}

// Info reports what the filter has loaded. It never consults Blocked, which counts.
func (f *Filter) Info() Info {
	if f == nil {
		return Info{}
	}
	out := Info{
		IPFilterEnabled: f.cfg.IPFilterEnabled,
		IPFilterFile:    f.cfg.IPFilterFile,
		GeoIPEnabled:    f.cfg.GeoIPEnabled,
		GeoIPDatabase:   f.cfg.GeoIPDatabase,
	}
	if ipf := f.ipf.Load(); ipf != nil {
		out.Parsed, out.Blocking, out.Merged, out.Skipped = ipf.Parsed, ipf.Blocking, ipf.Len(), ipf.Skipped
		out.IPFilterLoaded = time.Unix(0, f.ipfLoaded.Load())
	}
	out.GeoIPLoaded, out.BlockedCountries = f.geo.Ready()
	return out
}

// Files describes the enabled data files for the admin surface.
func (f *Filter) Files() []FileInfo {
	if f == nil {
		return nil
	}
	var out []FileInfo
	add := func(name, path string) {
		info := FileInfo{Name: name, Path: path}
		if st, err := os.Stat(path); err == nil {
			info.Exists, info.Size, info.Modified = true, st.Size(), st.ModTime()
		}
		out = append(out, info)
	}
	if f.cfg.IPFilterEnabled {
		add("ipfilter", f.cfg.IPFilterFile)
	}
	if f.cfg.GeoIPEnabled {
		add("GeoIP database", f.cfg.GeoIPDatabase)
	}
	return out
}

// Reload re-reads the range list and reopens the country database now. A half that
// fails keeps what it had; the errors are joined.
func (f *Filter) Reload() error {
	if f == nil {
		return nil
	}
	var errs []error
	if f.cfg.IPFilterEnabled {
		ipf, err := LoadIPFilter(f.cfg.IPFilterFile, f.cfg.IPFilterMinLevel)
		if err != nil {
			errs = append(errs, err)
		} else {
			f.storeIPFilter(ipf)
			logging.Infof("ipfilter reloaded: %d range(s) parsed, %d blocking, %d merged, %d skipped",
				ipf.Parsed, ipf.Blocking, ipf.Len(), ipf.Skipped)
		}
	}
	if f.geo != nil && f.geo.fileExists() {
		if err := f.geo.reloadDatabase(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Country exposes the country code for an address, or "" when unknown or GeoIP is
// off. Separate from Blocked so logs and the dashboard can report a country without
// implying a verdict.
func (f *Filter) Country(ip net.IP) string {
	if f == nil {
		return ""
	}
	return f.geo.Lookup(ip)
}

// Close releases the GeoIP database handle.
func (f *Filter) Close() error {
	if f == nil {
		return nil
	}
	return f.geo.Close()
}

// reloadIPFilterLoop re-reads the range list on a timer. A failed reload keeps the
// previous list: an operator mid-edit must not accidentally disable filtering, and a
// truncated file read at the wrong moment is exactly how that would happen.
func (f *Filter) reloadIPFilterLoop(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			f.reloadIPFilterOnce()
		case <-ctx.Done():
			return
		}
	}
}

func (f *Filter) reloadIPFilterOnce() {
	st, err := os.Stat(f.cfg.IPFilterFile)
	if err == nil {
		modNano := st.ModTime().UnixNano()
		sz := st.Size()
		if f.ipf.Load() != nil && modNano == f.ipfModNano.Load() && sz == f.ipfSize.Load() {
			return
		}
	}
	ipf, err := LoadIPFilter(f.cfg.IPFilterFile, f.cfg.IPFilterMinLevel)
	if err != nil {
		logging.Errorf("ipfilter reload failed, keeping the previous list: %v", err)
		return
	}
	f.storeIPFilter(ipf)
	logging.Infof("ipfilter reloaded: %d range(s) parsed, %d blocking, %d merged, %d skipped",
		ipf.Parsed, ipf.Blocking, ipf.Len(), ipf.Skipped)
}

// storeIPFilter swaps a freshly read range list in and notes when.
func (f *Filter) storeIPFilter(ipf *IPFilter) {
	f.ipf.Store(ipf)
	f.ipfLoaded.Store(time.Now().UnixNano())
	if f.cfg.IPFilterFile != "" {
		if st, err := os.Stat(f.cfg.IPFilterFile); err == nil {
			f.ipfModNano.Store(st.ModTime().UnixNano())
			f.ipfSize.Store(st.Size())
		}
	}
	f.changed()
}

// changed tells the OnChange callback, if one is set.
func (f *Filter) changed() {
	if fn := f.onChange.Load(); fn != nil && *fn != nil {
		(*fn)()
	}
}
