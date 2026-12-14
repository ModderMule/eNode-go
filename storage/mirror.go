package storage

import (
	"encoding/binary"
	"slices"
	"sync"
)

// mirrorKey is a pointer-free [24]byte key (16-byte hash + 8-byte big-endian size).
type mirrorKey [fileMapKeyLen]byte

func makeMirrorKey(hash []byte, size uint64) mirrorKey {
	var k mirrorKey
	copy(k[:hashLen], hash)
	binary.BigEndian.PutUint64(k[hashLen:], size)
	return k
}

// mirrorRec is a compact mirrored file record: ~80 bytes instead of a full File +
// slice header per origin reference. Media tags are allocated only when present,
// and the first origin reference is stored inline so single-origin files allocate
// zero ref slices.
type mirrorRec struct {
	hash      [hashLen]byte
	size      uint64
	name      string
	sources   uint32
	completed uint32
	media     *memMedia
	first     mirrorRef
	typ       uint8
	flags     uint8
}

const (
	mirrorLive uint8 = 1 << iota
	mirrorMore       // additional origin refs live in Mirror.moreRefs[id]
)

// Mirror is a searchable in-memory copy of files that other servers reported:
// what a walk of their catalogues returned. It is kept apart from every Engine
// on purpose. A mirrored file has no client and no source here, and it must
// never be served on to a third server or counted as this server's own.
//
// A file is held once however many origins report it, with a reference per
// origin. A reference carries the walk that last saw the file, which is how a
// file leaves: after a walk of an origin completes, Sweep drops that origin's
// references the walk did not renew.
//
// It reuses the memory engine's name index, so a keyword search costs what it
// costs there.
type Mirror struct {
	mu       sync.RWMutex
	maxFiles int

	files map[mirrorKey]uint32
	// byHash lists the ids of each hash's files, one per size, for hash searches.
	byHash   map[[hashLen]byte][]uint32
	recs     slab[mirrorRec]
	moreRefs map[uint32][]mirrorRef
	names    nameIndex
	free     []uint32
	count    int
}

// mirrorRef is one origin's claim on a file.
type mirrorRef struct {
	origin    uint32
	walk      uint32
	sources   uint32
	completed uint32
}

// NewMirror returns a mirror that holds at most maxFiles files.
func NewMirror(maxFiles int) *Mirror {
	return &Mirror{
		maxFiles: maxFiles,
		files:    map[mirrorKey]uint32{},
		byHash:   map[[hashLen]byte][]uint32{},
		moreRefs: map[uint32][]mirrorRef{},
		names:    newNameIndex(),
	}
}

// Put records that origin reported files during walk. It returns how many were
// taken: a file the mirror has no room for is left out, though one it already
// holds is always updated.
//
// Only what describes a file is kept. Whatever the caller left in SourceID,
// SourcePort or Meta is dropped, and fields are normalized identically to local offers.
func (m *Mirror) Put(origin, walk uint32, files []File) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	taken := 0
	for _, f := range files {
		if len(f.Hash) != hashLen || f.Name == "" {
			continue
		}
		f = NormalizeFile(f)
		if f.Type == "" {
			f.Type = GetFileType(f.Name)
		}
		f.SourceID, f.SourcePort, f.Meta = 0, 0, nil
		ref := mirrorRef{origin: origin, walk: walk, sources: f.Sources, completed: f.Completed}
		key := makeMirrorKey(f.Hash, f.Size)
		id, ok := m.files[key]
		if !ok {
			if m.count >= m.maxFiles {
				continue
			}
			id = m.allocLocked()
			m.files[key] = id
			hk := hashArray(f.Hash)
			m.byHash[hk] = append(m.byHash[hk], id)
			m.count++
			rec := m.recs.at(id)
			setMirrorRecLocked(rec, f)
			rec.first = ref
			rec.sources = ref.sources
			rec.completed = ref.completed
			m.names.indexName(id, rec.name)
			taken++
			continue
		}
		rec := m.recs.at(id)
		if rec.name != f.Name {
			m.names.renameFile(id, rec.name, f.Name)
		}
		setMirrorRecLocked(rec, f)
		m.setRefLocked(id, ref)
		m.countLocked(id)
		taken++
	}
	return taken
}

// Sweep ends a completed walk of origin: every file origin referenced that the
// walk did not see loses that reference, and a file left without any is removed.
// It returns how many files were removed.
func (m *Mirror) Sweep(origin, walk uint32) int {
	return m.dropRefs(func(r mirrorRef) bool { return r.origin == origin && r.walk != walk })
}

// Drop removes everything origin reported, and returns how many files went.
func (m *Mirror) Drop(origin uint32) int {
	return m.dropRefs(func(r mirrorRef) bool { return r.origin == origin })
}

// Search returns up to limit files that match expr. The counts of a file several
// origins report are the largest any of them gave: nothing says their users
// differ, so they are not added up.
func (m *Mirror) Search(expr *SearchExpr, limit int) []File {
	if expr == nil || limit <= 0 || searchPrunes(expr) {
		return nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []File
	matcher := &searchMatcher{}
	match := func(id uint32) bool {
		rec := m.recs.at(id)
		if rec.flags&mirrorLive == 0 {
			return false
		}
		f := rec.file(false)
		if matcher.match(expr, f) {
			f.Hash = append([]byte(nil), rec.hash[:]...)
			out = append(out, f)
		}
		return len(out) >= limit
	}
	ids, all := m.names.candidates(expr, max(candidateFloor, m.count/8), m.hashIDsLocked)
	if all {
		for id := range m.recs.len() {
			if match(uint32(id)) {
				break
			}
		}
		return out
	}
	for _, id := range ids {
		if match(id) {
			break
		}
	}
	return out
}

// Len is how many files the mirror holds.
func (m *Mirror) Len() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.count
}

// OriginFiles is how many files origin currently has a reference to.
func (m *Mirror) OriginFiles(origin uint32) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n := 0
	for i := range m.recs.len() {
		id := uint32(i)
		rec := m.recs.at(id)
		if rec.flags&mirrorLive == 0 {
			continue
		}
		if rec.first.origin == origin {
			n++
			continue
		}
		if rec.flags&mirrorMore != 0 {
			for _, r := range m.moreRefs[id] {
				if r.origin == origin {
					n++
					break
				}
			}
		}
	}
	return n
}

// allocLocked returns a free record id.
func (m *Mirror) allocLocked() uint32 {
	if n := len(m.free); n > 0 {
		id := m.free[n-1]
		m.free = m.free[:n-1]
		return id
	}
	return m.recs.push(mirrorRec{})
}

// setRefLocked renews origin's reference to file id, or adds it.
func (m *Mirror) setRefLocked(id uint32, ref mirrorRef) {
	rec := m.recs.at(id)
	if rec.first.origin == ref.origin {
		rec.first = ref
		return
	}
	if rec.flags&mirrorMore != 0 {
		more := m.moreRefs[id]
		for i, r := range more {
			if r.origin == ref.origin {
				more[i] = ref
				return
			}
		}
		m.moreRefs[id] = append(more, ref)
		return
	}
	m.moreRefs[id] = []mirrorRef{ref}
	rec.flags |= mirrorMore
}

// countLocked sets file id's counts to the largest its references give.
func (m *Mirror) countLocked(id uint32) {
	rec := m.recs.at(id)
	rec.sources, rec.completed = rec.first.sources, rec.first.completed
	if rec.flags&mirrorMore == 0 {
		return
	}
	for _, r := range m.moreRefs[id] {
		rec.sources = max(rec.sources, r.sources)
		rec.completed = max(rec.completed, r.completed)
	}
}

// dropRefs removes the references gone reports, and the files left without one.
func (m *Mirror) dropRefs(gone func(mirrorRef) bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	var dead []uint32
	for i := range m.recs.len() {
		id := uint32(i)
		rec := m.recs.at(id)
		if rec.flags&mirrorLive == 0 {
			continue
		}
		firstGone := gone(rec.first)
		changed := firstGone
		var more []mirrorRef
		if rec.flags&mirrorMore != 0 {
			raw := m.moreRefs[id]
			kept := raw[:0]
			for _, r := range raw {
				if gone(r) {
					changed = true
				} else {
					kept = append(kept, r)
				}
			}
			more = kept
		}
		if !changed {
			continue
		}
		if firstGone {
			if len(more) == 0 {
				delete(m.files, makeMirrorKey(rec.hash[:], rec.size))
				m.unlinkHashLocked(rec.hash, id)
				m.names.removeFile(rec.name)
				if rec.flags&mirrorMore != 0 {
					delete(m.moreRefs, id)
				}
				*rec = mirrorRec{}
				m.count--
				dead = append(dead, id)
				continue
			}
			rec.first = more[0]
			more = slices.Delete(more, 0, 1)
		}
		if rec.flags&mirrorMore != 0 {
			if len(more) == 0 {
				delete(m.moreRefs, id)
				rec.flags &^= mirrorMore
			} else {
				m.moreRefs[id] = more
			}
		}
		m.countLocked(id)
	}
	if len(dead) == 0 {
		return 0
	}
	// The ids are purged from the index before they are reused, so a new file
	// does not inherit the words of the one that held its id.
	deadSet := make(map[uint32]struct{}, len(dead))
	for _, id := range dead {
		deadSet[id] = struct{}{}
	}
	m.names.purge(func(id uint32) bool {
		_, ok := deadSet[id]
		return ok
	})
	m.free = append(m.free, dead...)
	if m.names.needsRebuild() || (len(m.free) > 1024 && len(m.free) > m.recs.len()/4) {
		m.compactLocked()
	}
	return len(dead)
}

// compactLocked densely renumbers live mirror records and rebuilds maps & nameIndex.
func (m *Mirror) compactLocked() {
	var recs slab[mirrorRec]
	files := make(map[mirrorKey]uint32, m.count)
	byHash := make(map[[hashLen]byte][]uint32, len(m.byHash))
	moreRefs := make(map[uint32][]mirrorRef, len(m.moreRefs))
	names := newNameIndex()

	for i := range m.recs.len() {
		oldID := uint32(i)
		rec := m.recs.at(oldID)
		if rec.flags&mirrorLive == 0 {
			continue
		}
		newID := recs.push(*rec)
		files[makeMirrorKey(rec.hash[:], rec.size)] = newID
		byHash[rec.hash] = append(byHash[rec.hash], newID)
		if rec.flags&mirrorMore != 0 {
			moreRefs[newID] = m.moreRefs[oldID]
		}
		names.indexName(newID, rec.name)
	}
	m.recs = recs
	m.files = files
	m.byHash = byHash
	m.moreRefs = moreRefs
	m.names = names
	m.free = nil
}

// hashIDsLocked lists the ids of the files of hash, of size or of any size when size
// is 0.
func (m *Mirror) hashIDsLocked(hash []byte, size uint64) []uint32 {
	var ids []uint32
	for _, id := range m.byHash[hashArray(hash)] {
		if size == 0 || m.recs.at(id).size == size {
			ids = append(ids, id)
		}
	}
	return ids
}

// unlinkHashLocked removes id from the files listed under hash.
func (m *Mirror) unlinkHashLocked(hk [hashLen]byte, id uint32) {
	ids := slices.DeleteFunc(m.byHash[hk], func(x uint32) bool { return x == id })
	if len(ids) == 0 {
		delete(m.byHash, hk)
		return
	}
	m.byHash[hk] = ids
}

func setMirrorRecLocked(rec *mirrorRec, file File) {
	rec.name = file.Name
	rec.size = file.Size
	rec.hash = hashArray(file.Hash)
	rec.flags |= mirrorLive
	rec.typ = memTypeOther
	for i, typ := range memFileTypes {
		if typ == file.Type {
			rec.typ = uint8(i)
			break
		}
	}
	md := memMedia{
		title: file.Title, artist: file.Artist, album: file.Album, codec: file.Codec,
		runtime: file.Runtime, bitrate: file.Bitrate,
	}
	if rec.typ == memTypeOther {
		md.typ = file.Type
	}
	if md == (memMedia{}) {
		rec.media = nil
		return
	}
	rec.media = &md
}

func (rec *mirrorRec) file(own bool) File {
	f := File{
		Hash:      rec.hash[:],
		Name:      rec.name,
		Size:      rec.size,
		Sources:   rec.sources,
		Completed: rec.completed,
	}
	if own {
		f.Hash = append([]byte(nil), rec.hash[:]...)
	}
	if rec.typ != memTypeOther {
		f.Type = memFileTypes[rec.typ]
	}
	if md := rec.media; md != nil {
		f.Title, f.Artist, f.Album, f.Codec = md.title, md.artist, md.album, md.codec
		f.Runtime, f.Bitrate = md.runtime, md.bitrate
		if rec.typ == memTypeOther {
			f.Type = md.typ
		}
	}
	return f
}
