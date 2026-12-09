package main

import (
	"enode/admin"
	"enode/memguard"
	"enode/meta"
	"enode/serverlink"
)

// registerMemoryCaches hands the memory guard the caches and in-memory feeds it
// may shed: the eD2K meta search cache, the MetaApi.Search chunk cache, meta
// feeds, the metafile cache, and the three serverlink caches. Each is looked up
// at every shed, since a reload can replace the meta search cache or feeds.
func registerMemoryCaches(g *memguard.Guard, searcher *meta.Searcher, api *metaAPIRuntime, serverSearch *serverSearchRuntime) {
	if searcher != nil {
		g.Register("metaSearch", func() memguard.Shedder {
			if c := searcher.SearchCache(); c != nil {
				return c
			}
			return nil
		})
		g.Register("metaApiSearch", func() memguard.Shedder {
			if c := searcher.CatalogCache(); c != nil {
				return c
			}
			return nil
		})
		for _, netName := range []string{meta.NetworkTorrent, meta.NetworkUsenet, meta.NetworkKad, meta.NetworkWeb} {
			network := netName
			g.Register("metaFeed:"+network, func() memguard.Shedder {
				if f := searcher.Feed(network); f != nil {
					return f
				}
				return nil
			})
		}
	}
	if api != nil && api.fetcher != nil {
		g.Register("metafile", func() memguard.Shedder { return fetcherCache{api.fetcher} })
	}
	if serverSearch != nil {
		if serverSearch.svc != nil {
			g.Register("serverlinkServe", func() memguard.Shedder {
				if c := serverSearch.svc.Cache(); c != nil {
					return c
				}
				return nil
			})
		}
		if serverSearch.searcher != nil {
			g.Register("serverlinkSearch", func() memguard.Shedder {
				if c := serverSearch.searcher.SearchCache(); c != nil {
					return c
				}
				return nil
			})
		}
	}
	var catServers *serverlink.Searcher
	if api != nil && api.servers != nil {
		catServers = api.servers
	} else if serverSearch != nil && serverSearch.searcher != nil {
		catServers = serverSearch.searcher
	}
	if catServers != nil && catServers.CatalogEnabled() {
		g.Register("serverlinkCatalog", func() memguard.Shedder { return serverlinkCatalogCache{catServers} })
	}
}

// memoryGuardView is the guard's state for the Runtime tab.
func memoryGuardView(st memguard.Stats) *admin.MemoryGuardView {
	view := &admin.MemoryGuardView{
		Enabled:       st.Enabled,
		Limit:         st.Limit,
		Source:        st.Source,
		ShedAtPercent: st.ShedAtPercent,
		KeepPercent:   st.KeepPercent,
		LiveHeap:      st.LiveHeap,
		Sheds:         st.Sheds,
		LastShedBytes: st.LastShedBytes,
		Caches:        make([]admin.MemoryCacheView, 0, len(st.Caches)),
	}
	if !st.LastShed.IsZero() {
		view.LastShed = admin.FormatTime(st.LastShed)
	}
	for _, c := range st.Caches {
		view.Caches = append(view.Caches, admin.MemoryCacheView{Name: c.Name, Entries: c.Entries, Bytes: c.Bytes})
	}
	return view
}

// fetcherCache is the metafile cache as a memguard.Shedder.
type fetcherCache struct {
	f interface {
		ShedCache(keep float64) int64
		CacheBytes() int64
		CacheLen() int
	}
}

func (c fetcherCache) Shed(keep float64) int64 { return c.f.ShedCache(keep) }
func (c fetcherCache) Bytes() int64            { return c.f.CacheBytes() }
func (c fetcherCache) Len() int                { return c.f.CacheLen() }

// serverlinkCatalogCache adapts *serverlink.Searcher's catalog cache to memguard.Shedder.
type serverlinkCatalogCache struct {
	s *serverlink.Searcher
}

func (c serverlinkCatalogCache) Shed(keep float64) int64 { return c.s.ShedCatalogCache(keep) }
func (c serverlinkCatalogCache) Bytes() int64            { return c.s.CatalogCacheBytes() }
func (c serverlinkCatalogCache) Len() int                { return c.s.CatalogCacheLen() }
