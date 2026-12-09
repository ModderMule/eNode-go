package contentfilter

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
)

// HashSize is the length of an eD2K file hash (MD4).
const HashSize = 16

// HashList is a set of eD2K file hashes loaded from a list file. It is immutable once
// built — a reload builds a new one and swaps the pointer — so lookups take no lock.
// Hashes are stored in a sorted, pointer-free slice with a 256-bucket prefix index
// (~45% less RAM than a Go map and zero GC pointers).
// A nil *HashList holds nothing.
type HashList struct {
	hashes  [][HashSize]byte
	buckets [257]uint32
	// Parsed counts the lines that yielded a hash (duplicates included), Skipped the
	// lines that were neither a hash, a comment nor blank.
	Parsed  int
	Skipped int
}

// LoadHashList reads a hash list file. A missing file is an error.
func LoadHashList(path string) (*HashList, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open hash list: %w", err)
	}
	defer f.Close()
	list, err := ParseHashList(f)
	if err != nil {
		return nil, fmt.Errorf("read hash list %s: %w", path, err)
	}
	return list, nil
}

// ParseHashList reads the format the ed2k-server update service publishes: one eD2K
// hash (32 hex characters) per line, a '#' line is a comment, and anything after a ';'
// is an inline comment — by convention the file name that justified the entry.
//
// Lines are handled as bytes, never decoded: those comments carry eD2K file names,
// which are arbitrary bytes in any encoding, and a strict UTF-8 read would fail the
// whole list on the first one. A malformed line is counted and skipped, never fatal,
// for the same reason — one bad line must not disarm the list.
func ParseHashList(r io.Reader) (*HashList, error) {
	list := &HashList{}
	var raw [][HashSize]byte
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if i := bytes.IndexByte(line, ';'); i >= 0 {
			line = bytes.TrimSpace(line[:i])
			if len(line) == 0 {
				continue
			}
		}
		var hash [HashSize]byte
		if len(line) != hex.EncodedLen(HashSize) {
			list.Skipped++
			continue
		}
		if _, err := hex.Decode(hash[:], line); err != nil {
			list.Skipped++
			continue
		}
		raw = append(raw, hash)
		list.Parsed++
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		slices.SortFunc(raw, func(a, b [HashSize]byte) int {
			return bytes.Compare(a[:], b[:])
		})
		raw = slices.Compact(raw)
		// Shrink backing array to exact size so parse headroom is not retained.
		if cap(raw) > len(raw) {
			exact := make([][HashSize]byte, len(raw))
			copy(exact, raw)
			raw = exact
		}
		list.hashes = raw
		var counts [256]uint32
		for i := range raw {
			counts[raw[i][0]]++
		}
		var off uint32
		for b := range 256 {
			list.buckets[b] = off
			off += counts[b]
		}
		list.buckets[256] = off
	}
	return list, nil
}

// Len is the number of distinct hashes.
func (l *HashList) Len() int {
	if l == nil {
		return 0
	}
	return len(l.hashes)
}

// Contains reports whether hash is listed. Anything but a 16-byte hash is not.
func (l *HashList) Contains(hash []byte) bool {
	if l == nil || len(hash) != HashSize || len(l.hashes) == 0 {
		return false
	}
	b := hash[0]
	lo, hi := l.buckets[b], l.buckets[int(b)+1]
	if lo == hi {
		return false
	}
	sub := l.hashes[lo:hi]
	i := sort.Search(len(sub), func(k int) bool {
		return bytes.Compare(sub[k][:], hash) >= 0
	})
	return i < len(sub) && bytes.Equal(sub[i][:], hash)
}
