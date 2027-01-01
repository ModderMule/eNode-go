package ed2k

import (
	"strings"

	"enode/storage"
)

const minZlibPayloadOnSend = 128

const (
	// searchResultOverhead is the row count and the more-results byte.
	searchResultOverhead = 4 + 1
	// searchRowFixedBytes is the most a row takes beside its text: hash, ID, port and
	// tag count, then 12 tags of a type, a 3-byte name and at most a uint32 each.
	searchRowFixedBytes = 16 + 4 + 2 + 4 + 12*8
	// searchRowMetaBytes is the same for the 13 meta tags, one of which is a uint64.
	searchRowMetaBytes = 13 * 12
)

type ServerConfig struct {
	Name        string
	Description string
	Address     string
	Hash        []byte
	TCPPort     uint16
	TCPFlags    uint32
	// IPv6 is the server's own public IPv6 (16 network-order bytes), advertised as
	// a CT_MOD_SVR_IP_V6 (0xaf) hash tag in OP_SERVERIDENT. Empty omits the tag.
	IPv6 []byte
	// NatPort is the server's NAT-rendezvous UDP port, advertised as a TagNatPort
	// (0x9d) uint16 tag in OP_SERVERIDENT so a client learns where to REGISTER/SYNC2.
	// Zero omits the tag (feature off or NAT disabled).
	NatPort uint16
	// ClientIPv6 is the IPv6 the server observed *this* session arriving on (16
	// network-order bytes), reflected back as a CT_MOD_YOUR_IP (0xad) hash tag.
	// Unlike the fields above it is per-session, not per-server. Empty omits the tag.
	ClientIPv6 []byte
	// ClientIPv6Status is the IPv6Status* bitfield describing what the server knows
	// about this session's IPv6, sent as a TagIPv6Status (0xab) uint8 tag. Zero omits
	// the tag, which is also how "the server has no verdict" is expressed.
	ClientIPv6Status uint8
	// IPv6Callback is the TagIPv6Callback (0xaa) feature byte offering this session
	// the IPv6 callback (IPv6CallbackBit). Zero omits the tag.
	IPv6Callback uint8
	// MetaAPI advertises the client-facing Meta API. A zero value omits its tags.
	MetaAPI MetaAPIAdvert
	// Ed3k is the ed3k:node link of the server's ed3k index node, sent as ST_ED3K
	// (TagEd3k, 0xe3). Empty omits the tag.
	Ed3k string
	// UDPFlags is the server's UDP flag word, sent as ST_UDPFLAGS (TagServerUDPFlags).
	// Zero omits the tag.
	UDPFlags uint32
	// NatToken is this session's token (NAT-T proof and takeover), sent as TagNatToken
	// with TagNatProof. Empty omits both.
	NatToken []byte
	// NattIPv6 is the NattIPv6* feature byte, sent as TagNattIPv6 next to NatToken.
	// Zero omits it.
	NattIPv6 uint8
	// offerV1 is the OFFERFILES v1 advertisement, only for the post-login packet of
	// a session that asked for it.
	offerV1 *offerV1Policy
}

// MetaAPIAdvert is what OP_SERVERIDENT tells a client about the Meta API.
type MetaAPIAdvert struct {
	// URL is the API's base URL, sent as TagMetaAPI (0x9e). Empty omits every tag.
	URL string
	// Version is the highest contract major version served, TagMetaAPIVersion (0x9f).
	Version uint32
	// Fingerprint is "sha256/<base64>" of the certificate's SPKI, TagMetaAPIFingerprint
	// (0x9c). Empty omits it.
	Fingerprint string
}

type LoginRequest struct {
	Hash []byte
	ID   uint32
	Port uint16
	Tags []NamedTag
}

func ParseLoginRequest(data *Buffer) (LoginRequest, error) {
	out := LoginRequest{}
	hash := data.Get(16)
	if len(hash) != 16 {
		return out, ErrOutOfBounds
	}
	out.Hash = append([]byte(nil), hash...)
	id, err := data.GetUInt32LE()
	if err != nil {
		return out, err
	}
	out.ID = id
	port, err := data.GetUInt16LE()
	if err != nil {
		return out, err
	}
	out.Port = port
	tags, err := data.GetTags()
	if err != nil {
		return out, err
	}
	out.Tags = tags
	return out, nil
}

// SourceFormat selects how a found-sources reply encodes each source.
type SourceFormat int

const (
	// FormatClassic is the standard OP_FOUNDSOURCES layout, byte-identical to the
	// pre-IPv6 output. Safe for every client.
	FormatClassic SourceFormat = iota
	// FormatSentinel is FormatClassic plus the eMuleAI 0xFFFFFFFF+16-byte sentinel
	// for sources whose only routable address is IPv6. It desyncs a client that
	// lacks the sentinel parser, so it may only be sent to a session known to carry
	// it (connected over IPv6 or having sent CT_MOD_IP_V6).
	FormatSentinel
)

func BuildFoundSourcesPacket(fileHash []byte, sources []storage.Source) (*Buffer, error) {
	return buildFoundSourcesPacketWithOpcode(OpFoundSources, fileHash, sources, false, FormatClassic)
}

func BuildFoundSourcesObfuPacket(fileHash []byte, sources []storage.Source) (*Buffer, error) {
	return buildFoundSourcesPacketWithOpcode(OpFoundSourcesObfu, fileHash, sources, true, FormatClassic)
}

// BuildFoundSourcesSentinelPacket builds an OP_FOUNDSOURCES(_OBFU) reply that
// encodes IPv6-only sources with the sentinel form. Caller must have verified the
// requesting session parses it.
func BuildFoundSourcesSentinelPacket(fileHash []byte, sources []storage.Source, obfu bool) (*Buffer, error) {
	opcode := OpFoundSources
	if obfu {
		opcode = OpFoundSourcesObfu
	}
	return buildFoundSourcesPacketWithOpcode(opcode, fileHash, sources, obfu, FormatSentinel)
}

// HasHighID reports whether an ed2k ClientID is a routable HighID (a packed
// public IPv4) rather than a LowID handle or the unset 0. A source with a HighID
// is directly reachable over IPv4, so it is never replaced by the IPv6 sentinel.
//
// Read the other way round, it is also the test for whether an observed IPv4 can
// be handed to a client *as* its ID: a HighID is the packed address with the first
// octet in the low byte, so any address ending in .0 packs to a value at or below
// 0x00ffffff and comes back out of a client as a LowID. eMule states the rule from
// the client side — "we now know the servers just give *.*.*.0 users a lowID"
// (srchybrid/otherfunctions.h:448) — and drops its own .0 handling because of it.
func HasHighID(id uint32) bool {
	return id != 0 && !isLowID(id)
}

// sentinelForSource reports whether a source should be published with the IPv6
// sentinel: it has a verified-reachable IPv6 and no routable IPv4 HighID, so its
// only usable address is the IPv6. This matches eMuleAI's rule ("UINT_MAX means
// HighID with IPv6 only should not be listed here"): a LowID or v6-only source
// with a reachable v6 is better delivered as a direct v6 than as an uncallable
// LowID, and a v6-only source has no other reachable form at all.
func sentinelForSource(src storage.Source) bool {
	return sourceHasReachableIPv6(src) && !HasHighID(src.ID)
}

func buildFoundSourcesPacketWithOpcode(opcode uint8, fileHash []byte, sources []storage.Source, withObfuSettings bool, format SourceFormat) (*Buffer, error) {
	// The count is a single byte, so truncate the slice rather than the count:
	// uint8(256) is 0, which tells the client there are no sources and leaves the
	// 256 records that follow to be parsed as the next packet.
	sources = capWireSources(sources)
	pack := []PacketItem{
		{Type: TypeUint8, Value: opcode},
		{Type: TypeHash, Value: fileHash},
		{Type: TypeUint8, Value: uint8(len(sources))},
	}
	for _, src := range sources {
		useSentinel := format == FormatSentinel && sentinelForSource(src)
		// The port is sent verbatim for LowID sources too. There is no 0xFFFF
		// sentinel in the ed2k protocol: eMule stores whatever arrives here
		// (UpDownClient.cpp assigns m_userPort before it even looks at LowID) and
		// then republishes it through source exchange, so a fabricated port
		// propagates to peers that never contacted this server. Worse, ClientList
		// and DeadSourceList key on (IP, port), so the same peer learned via
		// OP_FOUNDSOURCES and via source exchange would never deduplicate.
		id := src.ID
		if useSentinel {
			id = SentinelIPv6ID
		}
		pack = append(pack,
			PacketItem{Type: TypeUint32, Value: id},
			PacketItem{Type: TypeUint16, Value: src.Port},
		)
		if withObfuSettings {
			// OP_FOUNDSOURCES_OBFU carries one "obfuscation settings" byte per source:
			// bit 0x01 supports crypt, 0x02 requests, 0x04 requires (matching eMule's
			// CreateSrcInfoPacket: (requires<<2)|(requests<<1)|(supports<<0)), and 0x80
			// meaning a 16-byte user hash follows.
			//
			// The hash is tied to crypt capability, as eMule expects (PartFile.cpp
			// AddSources warns when a hash is present for a source that isn't crypt
			// capable): send it only when the source advertised at least one crypt bit.
			// A non-crypt source therefore gets 0x00 and no hash — the requester used
			// OP_GETSOURCES_OBFU but cannot reach that peer obfuscated anyway.
			obf := src.CryptOptions & 0x07
			if obf != 0 && len(src.UserHash) == 16 {
				obf |= 0x80
			}
			pack = append(pack, PacketItem{Type: TypeUint8, Value: obf})
			if obf&0x80 != 0 {
				pack = append(pack, PacketItem{Type: TypeHash, Value: src.UserHash})
			}
		}
		if useSentinel {
			// The 16-byte IPv6 comes last, after any obfuscation fields — matching
			// eMuleAI PartFile.cpp AddSources, which reads it only after the crypt
			// options and user hash for an _OBFU source.
			pack = append(pack, PacketItem{Type: TypeHash, Value: src.IPv6})
		}
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

func isLowID(id uint32) bool {
	return id > 0 && id <= 0x00FFFFFF
}

// BuildSearchResultPacket builds OP_SEARCHRESULT (0x33): a uint32 result count, that many
// file records, then a single "more results available" byte.
//
// eMule's contract for that trailing byte is exact and narrow
// (srchybrid/SearchList.cpp:266-277): it must be the *only* trailing byte, and its value
// must be 0x00 or 0x01. Anything else — two bytes, or a 0x02 — is logged as unexpected
// AddData and the more-results flag is left false. So it is always emitted, with 0x00
// meaning "that was everything", rather than being omitted when there is no more: sending
// it unconditionally is what makes the length predictable, and 0x00 is exactly what a
// client that ignores the byte would infer anyway.
//
// Without this byte eMule never shows its "More" button, so a result set larger than one
// packet was silently truncated with no way for the user to ask for the rest.
func BuildSearchResultPacket(files []storage.File, moreAvailable bool) (*Buffer, error) {
	packet, err := buildSearchResultPacketRaw(files, moreAvailable)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

func buildSearchResultPacketRaw(files []storage.File, moreAvailable bool) (*Buffer, error) {
	pack := make([]PacketItem, 0, 3+len(files)*4)
	pack = append(pack,
		PacketItem{Type: TypeUint8, Value: OpSearchResult},
		PacketItem{Type: TypeUint32, Value: uint32(len(files))},
	)
	for i := range files {
		AddFile(&pack, searchResultRow(&files[i]))
	}
	more := uint8(0)
	if moreAvailable {
		more = 1
	}
	pack = append(pack, PacketItem{Type: TypeUint8, Value: more})

	return MakePacket(PrED2K, pack)
}

// BuildServerListPacket builds OP_SERVERLIST (0x32). The classic block is
// <v4count:uint8> followed by v4count × <ip:uint32 LE><port:uint16 LE>. When
// includeV6 is set and at least one configured server has a public IPv6, a trailing
// block <v6count:uint8> + v6count × <ipv6:16 network-order><port:uint16 LE> is
// appended. That trailing block is safe for legacy clients: the classic count is
// self-terminating, so a v4-only parser stops after v4count entries and ignores the
// rest. With no v6 servers (or includeV6 false) the packet is byte-identical to the
// pre-IPv6 form. An unclassifiable entry is skipped, not fatal — a single bad IP no
// longer silences the whole list.
func BuildServerListPacket(servers []storage.Server, includeV6 bool) (*Buffer, error) {
	type v4Entry struct {
		ip   uint32
		port uint16
	}
	type v6Entry struct {
		ip   [16]byte
		port uint16
	}
	var v4 []v4Entry
	var v6 []v6Entry
	for _, s := range servers {
		ipv4, ipv6, fam := ClassifyServerIP(s.IP)
		switch fam {
		case 4:
			if len(v4) < storage.MaxWireSources {
				v4 = append(v4, v4Entry{ip: ipv4, port: s.Port})
			}
		case 6:
			if includeV6 && len(v6) < storage.MaxWireSources {
				v6 = append(v6, v6Entry{ip: ipv6, port: s.Port})
			}
		}
	}

	pack := []PacketItem{
		{Type: TypeUint8, Value: OpServerList},
		{Type: TypeUint8, Value: uint8(len(v4))},
	}
	for _, e := range v4 {
		pack = append(pack,
			PacketItem{Type: TypeUint32, Value: e.ip},
			PacketItem{Type: TypeUint16, Value: e.port},
		)
	}
	if includeV6 && len(v6) > 0 {
		pack = append(pack, PacketItem{Type: TypeUint8, Value: uint8(len(v6))})
		for _, e := range v6 {
			ip := e.ip // copy so the packet item does not alias the loop variable
			pack = append(pack,
				PacketItem{Type: TypeHash, Value: ip[:]},
				PacketItem{Type: TypeUint16, Value: e.port},
			)
		}
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// ClassifyServerIP classifies a configured peer-server address for OP_SERVERLIST.
// It returns (packed LE uint32, _, 4) for an IPv4 address, (_, 16 network-order
// bytes, 6) for a globally routable IPv6 address, or (_, _, 0) for anything else
// (empty, loopback/link-local/ULA v6, or malformed). Built on IPv4ToInt32LE
// (misc.go) and ParsePublicIPv6 (address.go) so the wire builder and seedServers
// agree on which entries are advertisable.
func ClassifyServerIP(ip string) (v4 uint32, v6 [16]byte, fam int) {
	if n, err := IPv4ToInt32LE(ip); err == nil {
		return n, v6, 4
	}
	if b, ok := ParsePublicIPv6(ip); ok {
		return 0, b, 6
	}
	return 0, v6, 0
}

func BuildServerStatusPacket(clients, files int) (*Buffer, error) {
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpServerStatus},
		{Type: TypeUint32, Value: uint32(clients)},
		{Type: TypeUint32, Value: uint32(files)},
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// IDChangePorts are the words of OP_IDCHANGE after the observed IP.
type IDChangePorts struct {
	// ObfuscationTCPPort is the server's obfuscated TCP port, 0 when it has none.
	ObfuscationTCPPort uint16
	// NatCallback adds ClientTCPPort, for a client that set crypt support and
	// SrvCapNatTraversal on a server offering the callback.
	NatCallback bool
	// ClientTCPPort is the client's TCP port as the server sees it: the connection's
	// source port for a LowID, the listen port for a HighID.
	ClientTCPPort uint16
}

// BuildIDChangePacket builds OP_IDCHANGE in eMule's full documented layout,
// <newID 4><serverFlags 4><primaryTCPPort 4><observedClientIPv4 4>
// (srchybrid/Opcodes.h:182). The last two words are what make the packet 16 bytes
// instead of 8; both are additive, since eMule only ever lower-bounds the size —
// flags at offset 4 need size >= 8, the observed IP at offset 12 needs size >= 16
// (ServerSocket.cpp:264,307), and nothing rejects a longer packet.
//
// observedClientIPv4 is the address the server saw the session arrive from, and it
// is the only public-IPv4 source a LowID client has: eMule feeds it straight to
// SetPublicIP() (ServerSocket.cpp:349-350). A HighID client gets the same value it
// already reads out of its ID, which is exactly what eMule asserts.
//
// primaryTCPPort is annotated "(unused)" in the reference and is ignored by both
// surveyed clients; it carries the server's own listening port to match the name.
//
// ports decides the length after that:
//
//	16 — the server has no obfuscated TCP port.
//	20 — <obfuscation TCP port 4>, as ed2k-server sends. aMule up to 3.2.0 reads the
//	     observed IP only from 20 bytes on, and aMule learns the port from here.
//	24 — and <client TCP port 4>: Lugdunum's NAT form. Clients take this length as the
//	     sign that the NAT callback is really offered, so nothing else may reach it
//	     (docs/lugdunum-nat-callback.local.md#op_idchange).
func BuildIDChangePacket(id, tcpFlags uint32, primaryPort uint16, observedClientIPv4 uint32, ports IDChangePorts) (*Buffer, error) {
	// eMule zeroes a reported IP that looks like a LowID and ASSERTs on it
	// (ServerSocket.cpp:309-312), so send 0 rather than a value the client will
	// reject anyway. HasHighID also covers the v6-only session, whose IPv4 is 0
	// because it has no IPv4 to report.
	if !HasHighID(observedClientIPv4) {
		observedClientIPv4 = 0
	}
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpIDChange},
		{Type: TypeUint32, Value: id},
		{Type: TypeUint32, Value: tcpFlags},
		{Type: TypeUint32, Value: uint32(primaryPort)},
		{Type: TypeUint32, Value: observedClientIPv4},
	}
	if ports.ObfuscationTCPPort != 0 || ports.NatCallback {
		pack = append(pack, PacketItem{Type: TypeUint32, Value: uint32(ports.ObfuscationTCPPort)})
	}
	if ports.NatCallback {
		pack = append(pack, PacketItem{Type: TypeUint32, Value: uint32(ports.ClientTCPPort)})
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

func BuildCallbackFailedPacket() (*Buffer, error) {
	pack := []PacketItem{{Type: TypeUint8, Value: OpCallbackFailed}}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

func BuildServerIdentPacket(conf ServerConfig) (*Buffer, error) {
	// The server-IP field is informational, and 0 when no IPv4 is known — an
	// unconfigured address, or an IPv6 bind such as "::". Failing the build instead
	// cost the session the whole packet: server name, IPv6 tags and ST_IPV6_STATUS.
	ip, err := IPv4ToInt32LE(conf.Address)
	if err != nil {
		ip = 0
	}
	tags := []Tag{
		{Type: TypeString, Code: TagName, Data: conf.Name},
		{Type: TypeString, Code: TagDescription, Data: conf.Description},
	}
	// Advertise the server's own IPv6 as a hash tag. eMule's OP_SERVERIDENT tag
	// loop consumes unknown name-IDs and unknown trailing tags without
	// disconnecting, so this is backward-compatible; a v6-aware client reads it.
	if len(conf.IPv6) == 16 {
		// Twice: ed2k-server sends it as ST_IPV6 0xae, the only one aMule reads.
		tags = append(tags,
			Tag{Type: TypeHash, Code: TagModSvrIPv6, Data: conf.IPv6},
			Tag{Type: TypeHash, Code: TagModIPv6, Data: conf.IPv6})
	}
	// Advertise the NAT-rendezvous UDP port so a client can REGISTER/SYNC2 without
	// assuming the default port. Same
	// backward-compatible tag loop as the IPv6 tag above — a legacy client ignores it.
	if conf.NatPort != 0 {
		tags = append(tags, Tag{Type: TypeUint16, Code: TagNatPort, Data: conf.NatPort})
	}
	// Meta API discovery (enode.meta.v1). Only when the API is on, so every other
	// server's packet is unchanged; a legacy client skips the tags like the ones above.
	if conf.MetaAPI.URL != "" {
		tags = append(tags,
			Tag{Type: TypeString, Code: TagMetaAPI, Data: conf.MetaAPI.URL},
			Tag{Type: TypeUint32, Code: TagMetaAPIVersion, Data: conf.MetaAPI.Version})
		if conf.MetaAPI.Fingerprint != "" {
			tags = append(tags, Tag{Type: TypeString, Code: TagMetaAPIFingerprint, Data: conf.MetaAPI.Fingerprint})
		}
	}
	// The ed3k index node (spec docs/ed2k-tags.md §2). Only when ed3k is on.
	if conf.Ed3k != "" {
		tags = append(tags, Tag{Type: TypeString, Code: TagEd3k, Data: conf.Ed3k})
	}
	if conf.UDPFlags != 0 {
		tags = append(tags, Tag{Type: TypeUint32, Code: TagServerUDPFlags, Data: conf.UDPFlags})
	}
	// Per session; always with TagNatProof, so a client never puts the token on UDP.
	if len(conf.NatToken) == 16 {
		tags = append(tags,
			Tag{Type: TypeHash, Code: TagNatToken, Data: conf.NatToken},
			Tag{Type: TypeUint32, Code: TagNatProof, Data: natProofVersion})
		if conf.NattIPv6 != 0 {
			tags = append(tags, Tag{Type: TypeUint8, Code: TagNattIPv6, Data: conf.NattIPv6})
		}
	}
	// Per-session reflection tags, appended last so the packet a legacy session
	// receives stays byte-identical to the pre-reflection server. Both ride the same
	// backward-compatible tag loop: eMule dispatches on the tag *name* and skips the
	// ones it does not know, but it consumes the value by *type*, so these use
	// TAGTYPE_HASH and TAGTYPE_UINT8 — types the reference reads by fixed length
	// (packets.cpp:470-472,479-483) rather than a type it would fail to skip.
	if len(conf.ClientIPv6) == 16 {
		tags = append(tags, Tag{Type: TypeHash, Code: TagModYourIP, Data: conf.ClientIPv6})
	}
	if conf.ClientIPv6Status != 0 {
		tags = append(tags, Tag{Type: TypeUint8, Code: TagIPv6Status, Data: conf.ClientIPv6Status})
	}
	if conf.IPv6Callback != 0 {
		tags = append(tags, Tag{Type: TypeUint8, Code: TagIPv6Callback, Data: conf.IPv6Callback})
	}
	// OFFERFILES v1, only in the post-login packet of a session that asked for it.
	// The string-named tags are old format, which every client skips by name.
	if conf.offerV1 != nil {
		tags = append(tags, conf.offerV1.tags()...)
	}
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpServerIdent},
		{Type: TypeHash, Value: conf.Hash},
		{Type: TypeUint32, Value: ip},
		{Type: TypeUint16, Value: conf.TCPPort},
		{Type: TypeTags, Value: tags},
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// BuildServerMessagePacket builds OP_SERVERMESSAGE (0x38). A multi-line message is one
// packet, not one per line: 16.40+ servers batch them and every client since expects it
// (srchybrid/ServerSocket.cpp:169-174).
//
// Line endings are forced to CRLF here rather than at any call site, so no future caller
// can bypass it. Both eMule trees would accept bare LF — the MFC client tokenises on
// _T("\r\n") and CString::Tokenize treats that as a *set of delimiter characters*, not a
// substring (the same idiom appears as Tokenize(_T(" \t\r\n")) "tokenize by whitespace"
// at srchybrid/DirectDownloadDlg.cpp:87), and the Qt client folds CR into LF before
// splitting. CRLF is emitted anyway because it is the convention every other server on
// the network uses, so it is the only form third-party clients are known to have been
// tested against: a client that splits on the literal two-character "\r\n" sees one line
// where we meant several, which is exactly the bug the Qt client carried until it
// switched to a character-set split.
func BuildServerMessagePacket(message string) (*Buffer, error) {
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpServerMessage},
		{Type: TypeString, Value: crlfMessageLines(message)},
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// BuildCallbackRequestedPacket builds the OP_CALLBACKREQUESTED (0x35) a firewalled
// target gets when someone asks to reach it: the requester's IPv4 and port, then the
// requester's crypt options and user hash. Clients read the trailer when the payload
// is at least 23 bytes (MFC ServerSocket.cpp, eMuleQt ServerConnect.cpp): without it
// the target calls back in plaintext with no hash to key obfuscation, which a
// requester that requires obfuscation refuses. Legacy clients only need the first 6.
func BuildCallbackRequestedPacket(ipv4 uint32, port uint16, cryptOptions byte, userHash []byte) (*Buffer, error) {
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpCallbackReqd},
		{Type: TypeUint32, Value: ipv4},
		{Type: TypeUint16, Value: port},
	}
	if len(userHash) == 16 {
		pack = append(pack,
			PacketItem{Type: TypeUint8, Value: cryptOptions & 0x07},
			PacketItem{Type: TypeHash, Value: userHash})
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// BuildCallbackRequestedIPv6Packet builds OP_IPV6_CALLBACKREQUESTED (0x26), which
// tells an opted-in firewalled target to dial a LowID requester over IPv6: the
// requester's 16-byte in6_addr (network byte order, emitted as a HASH like the
// sentinel / CT_MOD_SVR_IP_V6 paths) and its port, then — when userHash is 16
// bytes — the crypt options and user hash, exactly as in BuildCallbackRequestedPacket.
// The caller passes the hash only when both clients support obfuscation
// (ed2k-server #62); a parser that reads the first 18 bytes ignores the trailer.
func BuildCallbackRequestedIPv6Packet(ipv6 []byte, port uint16, cryptOptions byte, userHash []byte) (*Buffer, error) {
	pack := []PacketItem{
		{Type: TypeUint8, Value: OpCallbackReqdIPv6},
		{Type: TypeHash, Value: ipv6},
		{Type: TypeUint16, Value: port},
	}
	if len(userHash) == 16 {
		pack = append(pack,
			PacketItem{Type: TypeUint8, Value: cryptOptions & 0x07},
			PacketItem{Type: TypeHash, Value: userHash})
	}
	packet, err := MakePacket(PrED2K, pack)
	if err != nil {
		return nil, err
	}
	return MaybeCompressTCPPacket(packet, minZlibPayloadOnSend)
}

// BuildIPv6CallbackFailPacket builds the OP_CALLBACK_FAIL (0x36) that refuses an
// OpIPv6CallbackRequest or a classic OP_CALLBACKREQUEST: <target LowID:4 LE>
// <reason:1> (IPv6CallbackRefused*), so a requester with several requests
// outstanding knows which one failed and why. Only a 0x1C from a LowID requester,
// which no reason fits, still gets the empty 0x36 (BuildCallbackFailedPacket).
func BuildIPv6CallbackFailPacket(targetID uint32, reason uint8) (*Buffer, error) {
	return MakePacket(PrED2K, []PacketItem{
		{Type: TypeUint8, Value: OpCallbackFailed},
		{Type: TypeUint32, Value: targetID},
		{Type: TypeUint8, Value: reason},
	})
}

// crlfMessageLines rewrites a server message's line endings to CRLF. See
// BuildServerMessagePacket, its only caller, for why CRLF.
//
// Idempotent, so it is safe on text that already arrived CRLF-separated — the config
// layer hands us LF (config.normalizeMessageText), but the hardcoded messages in
// server_runtime.go and anything a future caller passes go through the same path.
func crlfMessageLines(s string) string {
	if !strings.ContainsAny(s, "\r\n") {
		return s
	}
	// Down to LF first — CRLF before lone CR, so a CRLF does not become two newlines —
	// then back up to CRLF in one pass.
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// capWireSources truncates to what a single-byte count can describe. Applied at
// the wire layer as well as in the engines so the count and the record count
// cannot disagree, whichever engine supplied the slice.
func capWireSources(sources []storage.Source) []storage.Source {
	if len(sources) > storage.MaxWireSources {
		return sources[:storage.MaxWireSources]
	}
	return sources
}

// searchResultRow is file as a search result carries it.
func searchResultRow(file *storage.File) SharedFile {
	return SharedFile{
		Name:       file.Name,
		Size:       file.Size,
		Type:       file.Type,
		Sources:    file.Sources,
		Completed:  file.Completed,
		Title:      file.Title,
		Artist:     file.Artist,
		Album:      file.Album,
		Runtime:    file.Runtime,
		Bitrate:    file.Bitrate,
		Codec:      file.Codec,
		Hash:       file.Hash,
		SourceID:   file.SourceID,
		SourcePort: file.SourcePort,
		Meta:       file.Meta,
	}
}

// searchPageRows is how many of files go in the next OP_SEARCHRESULT: at most
// storage.MaxSearchPage, and no more than fit storage.MaxSearchPageBytes. At least one,
// so paging always moves on.
func searchPageRows(files []storage.File) int {
	limit := min(len(files), storage.MaxSearchPage)
	size := searchResultOverhead
	for i := range limit {
		size += searchRowMaxBytes(&files[i])
		if size > storage.MaxSearchPageBytes {
			return max(i, 1)
		}
	}
	return limit
}

// searchRowMaxBytes is an upper bound of what AddFile writes for a row. A bound, so a
// page is measured without encoding it twice.
func searchRowMaxBytes(f *storage.File) int {
	n := searchRowFixedBytes + len(f.Name) + len(f.Type) + len(f.Title) + len(f.Artist) + len(f.Album) + len(f.Codec)
	if m := f.Meta; m != nil {
		n += searchRowMetaBytes + len(m.FilePath) + len(m.CatalogID) + len(m.Indexer) + len(m.Magnet)
	}
	return n
}
