package main

import (
	"context"
	"encoding/binary"
	"net"
	"time"

	"enode/ed3k"
	"enode/ed3k/ident"
	"enode/storage"
)

// ed3kBridgeEngine adds bridged ed3k nodes to the sources the engine answers
// (spec docs/ed2k-tags.md §6). The node is paired with the eD2K session of its
// CT_ED3K login only when that session logged in with the user hash derived from
// the node ID (§14.2) and comes from the IPv4 address observed on the node's ed3k
// connection; the user hash and crypt options of the source come from it, else
// none are sent.
type ed3kBridgeEngine struct {
	storage.Engine
	node    *ed3k.Node
	max     int
	pairing func(nodeID [16]byte, ipv4 net.IP) (userHash [16]byte, crypt byte, ok bool)
}

// Unwrap returns the engine underneath, for storage.UnwrapEngine.
func (e *ed3kBridgeEngine) Unwrap() storage.Engine { return e.Engine }

// GetSources adds the bridged nodes of the file to the engine's sources.
func (e *ed3kBridgeEngine) GetSources(hash []byte, size uint64) []storage.Source {
	return e.add(hash, e.Engine.GetSources(hash, size))
}

// GetSourcesByHash adds the bridged nodes of the file to the engine's sources.
func (e *ed3kBridgeEngine) GetSourcesByHash(hash []byte) []storage.Source {
	return e.add(hash, e.Engine.GetSourcesByHash(hash))
}

// GetSourcesBatch forwards batched source lookups to the wrapped engine and
// appends bridged ed3k nodes up to storage.MaxWireSources per key.
func (e *ed3kBridgeEngine) GetSourcesBatch(keys []storage.SourceLookupKey) map[storage.SourceLookupKey][]storage.Source {
	res := storage.GetSourcesBatch(e.Engine, keys)
	if res == nil {
		res = make(map[storage.SourceLookupKey][]storage.Source, len(keys))
	}
	for _, k := range keys {
		if srcs := e.add(k.Hash[:], res[k]); len(srcs) > 0 {
			res[k] = srcs
		}
	}
	return res
}

// GetSourcesByHashes forwards batched hash lookups to the wrapped engine and
// appends bridged ed3k nodes up to storage.MaxWireSources per hash.
func (e *ed3kBridgeEngine) GetSourcesByHashes(hashes [][]byte) map[[16]byte][]storage.Source {
	res := storage.GetSourcesByHashes(e.Engine, hashes)
	if res == nil {
		res = make(map[[16]byte][]storage.Source, len(hashes))
	}
	for _, h := range hashes {
		if len(h) != 16 {
			continue
		}
		var hk [16]byte
		copy(hk[:], h)
		if srcs := e.add(h, res[hk]); len(srcs) > 0 {
			res[hk] = srcs
		}
	}
	return res
}

func (e *ed3kBridgeEngine) add(hash []byte, srcs []storage.Source) []storage.Source {
	if len(hash) != 16 || len(srcs) >= storage.MaxWireSources {
		return srcs
	}
	need := min(e.max, storage.MaxWireSources-len(srcs))
	if need <= 0 {
		return srcs
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	bridged := e.node.BridgeSources(ctx, [16]byte(hash), need)
	if len(bridged) == 0 {
		return srcs
	}
	have := make(map[[6]byte]bool, len(srcs))
	for _, s := range srcs {
		have[sourceKey(s.ID, s.Port)] = true
	}
	for _, b := range bridged {
		if len(srcs) >= storage.MaxWireSources {
			break
		}
		ip := b.EP4.Addr().As4()
		id := binary.LittleEndian.Uint32(ip[:])
		if have[sourceKey(id, b.EP4.Port())] {
			continue
		}
		s := storage.Source{ID: id, Port: b.EP4.Port()}
		if e.pairing != nil {
			userHash, crypt, ok := e.pairing(b.NodeID, net.IP(ip[:]))
			if ok && userHash == ident.DerivedUserHash(b.NodeID) {
				s.UserHash, s.CryptOptions = userHash[:], crypt
			}
		}
		srcs = append(srcs, s)
	}
	return srcs
}

func sourceKey(id uint32, port uint16) [6]byte {
	var k [6]byte
	binary.LittleEndian.PutUint32(k[:4], id)
	binary.LittleEndian.PutUint16(k[4:], port)
	return k
}
