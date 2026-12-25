package ed2k

const (
	PrED2K  uint8 = 0xe3
	PrEMule uint8 = 0xc5
	PrZlib  uint8 = 0xd4
	PrNat   uint8 = 0xf1
	// PrKad and PrKadZlib are Kad's UDP markers. The server never speaks Kad; they are
	// here so a datagram meant for a client's Kad socket can avoid them.
	PrKad     uint8 = 0xe4
	PrKadZlib uint8 = 0xe5
)

const (
	OpLoginRequest     uint8 = 0x01
	OpHello            uint8 = 0x01
	OpHelloAnswer      uint8 = 0x4c
	OpServerMessage    uint8 = 0x38
	OpServerStatus     uint8 = 0x34
	OpIDChange         uint8 = 0x40
	OpGetServerList    uint8 = 0x14
	OpOfferFiles       uint8 = 0x15
	OpServerList       uint8 = 0x32
	OpServerIdent      uint8 = 0x41
	OpGetSources       uint8 = 0x19
	OpFoundSources     uint8 = 0x42
	OpSearchRequest    uint8 = 0x16
	OpSearchResult     uint8 = 0x33
	OpCallbackRequest  uint8 = 0x1c
	OpCallbackReqd     uint8 = 0x35
	OpCallbackFailed   uint8 = 0x36
	OpGetSourcesObfu   uint8 = 0x23
	OpFoundSourcesObfu uint8 = 0x44
	OpGlobSearchReq3   uint8 = 0x90
	OpGlobSearchReq2   uint8 = 0x92
	OpGlobGetSources2  uint8 = 0x94
	OpGlobServStatReq  uint8 = 0x96
	OpGlobServStatRes  uint8 = 0x97
	OpGlobSearchReq    uint8 = 0x98
	OpGlobSearchRes    uint8 = 0x99
	OpGlobGetSources   uint8 = 0x9a
	OpGlobFoundSources uint8 = 0x9b
	OpServerDescReq    uint8 = 0xa2
	OpServerDescRes    uint8 = 0xa3
	OpDisconnect       uint8 = 0x18
	// OpQueryMoreResult is the client's "More" button: an empty-payload request for the
	// next page of a search whose reply set the more-results flag
	// (srchybrid/SearchResultsWnd.cpp:1282).
	OpQueryMoreResult uint8 = 0x21
)

// Server-to-server gossip opcodes (srchybrid/Opcodes.h:201-205). These are the
// classic Lugdunum peer-exchange set, carried over UDP under PR_ED2K:
//
//	OpServerListReq  (0xa0)  "register me" — <ip 4 network order><port 2 LE>, and
//	                         Lugdunum treats it as an implicit list request too.
//	OpServerListRes  (0xa1)  the peer list — <count 1> then count × (<ip 4><port 2 LE>).
//	OpServerListReq2 (0xa4)  explicit "send me your list", empty payload.
//
// Both 0xa0 and 0xa1 are accepted only from the obfuscated gossip channel: the
// original binary logs "ignore non obfuscated OP_SERVER_LIST_REQ/_RES from %s" and
// drops the plaintext forms. 0xa1 is also overloaded — mldonkey *clients* emit it
// with an unrelated payload — so it is never trusted from a sender that has not
// completed the handshake (eserver: "received a servlist from unknown server %s:%d").
const (
	OpServerListReq  uint8 = 0xa0
	OpServerListRes  uint8 = 0xa1
	OpServerListReq2 uint8 = 0xa4
)

// IPv6 gossip opcodes (eNode-go extension). Lugdunum's OP_SERVER_LIST_RES is
// strictly IPv4 — <count 1> then count × (<ip 4><port 2>) — with no version field
// and no room to widen it, so IPv6 peers travel in their own request/response pair
// and 0xa1 stays byte-identical to what a real eserver emits.
//
//	OpServerListReqIPv6 (0xa7)  empty payload, the v6 analogue of 0xa4.
//	OpServerListResIPv6 (0xa8)  <count 1> then count × (<ipv6 16 network order><port 2 LE>).
//
// 0xa7/0xa8 are free in the *server↔client* namespace of the eMule trees:
// srchybrid/Opcodes.h ends that block at OP_SERVER_LIST_REQ2 0xa4, and the
// OP_FWCHECKUDPREQ 0xa7 / OP_KAD_FWTCPCHECK_ACK 0xa8 at :283-284 live in the separate
// client↔client block. That is the same reasoning that allocated
// OpGlobGetSourcesIPv6 0xa5 / 0xa6 above, which likewise coexist with client↔client
// OP_CHATCAPTCHAREQ/RES. Sent only to a peer that advertised FlagIPv6 in its
// OP_GLOBSERVSTATRES udpflags, so a stock eserver never sees them.
//
// They are not free in the original eserver, which no eMule header documents: 17.14
// and 17.15 both use UDP 0xa6 (client→server) and 0xa7 (server→client) for a NAT
// callback, with TCP 0x37 as the fallback notice. The directions differ from ours —
// eserver never sends 0xa7 to a server and never sends 0xa6 at all — so nothing is
// misrouted, but a client speaking both dialects must tell them apart by which kind
// of server it is talking to.
const (
	OpServerListReqIPv6 uint8 = 0xa7
	OpServerListResIPv6 uint8 = 0xa8
)

// IPv6 source-exchange opcodes (eNode-go extension).
//
// These carry the richer tag-block source format (§Format 2 of the IPv6 plan): a
// client opts in by sending the request opcode, and the server answers in the
// extended layout only to such a client. The values are virgin space above the
// classic high-water marks (OP_GETSOURCES_OBFU 0x23, OP_SERVER_LIST_REQ2 0xa4)
// and are free across every surveyed eMule tree, so a legacy client never emits
// them and its ProcessPacket drops them with a harmless default case.
// The original eserver does take UDP 0xa6 as a client→server NAT callback request;
// see the note on OpServerListReqIPv6 above.
const (
	OpGetSourcesIPv6       uint8 = 0x24
	OpFoundSourcesIPv6     uint8 = 0x25
	OpGlobGetSourcesIPv6   uint8 = 0xa5
	OpGlobFoundSourcesIPv6 uint8 = 0xa6
)

// Lugdunum eserver's LowID-to-LowID NAT callback (docs/lugdunum-nat-callback.local.md),
// also spoken by NeoLoader, eMuleQt and ed2k-server 0.9.85.
//
//	OpNatCallbackRequest      UDP 0xa6 client→server, obfuscated only: <target ID 4><requester ID 4>
//	OpNatCallbackRequestedUDP UDP 0xa7 server→client notice
//	OpNatCallbackRequested    TCP 0x37 server→client notice, the fallback
//	notice payload: <requester IP 4><requester UDP port 2 LE><requester ID 4><crypt flags 1>[<user hash 16>]
//
// UDP 0xa6/0xa7 share values with OpGlobFoundSourcesIPv6 and OpServerListReqIPv6 but
// not directions: this server only ever receives 0xa6 from a client and receives 0xa7
// only from a server, so the inbound switch takes 0xa6 as the request and 0xa7 as
// gossip. Sending 0xa7 to a client is always the notice.
const (
	OpNatCallbackRequest      uint8 = 0xa6
	OpNatCallbackRequestedUDP uint8 = 0xa7
	OpNatCallbackRequested    uint8 = 0x37
)

// OpNatKeepalive is UDP 0x9f client→server: <user hash 16>, or the proof form
// <user hash 16><counter u32 LE><mac 16> (natProofLen). ed2k-server uses it as a NAT
// keepalive; a foreign callback target bursts it after a TCP 0x37 so the server learns
// its UDP endpoint. 0x9f is free in the PR_ED2K UDP space
// (0x9e OP_INVALID_LOWID, 0xa0 OP_SERVER_LIST_REQ).
const OpNatKeepalive uint8 = 0x9f

// ed2k-server's LowID hole punch over the eD2K session (holepunch.go), offered by
// FlagHolePunch. All integers are little-endian.
//
//	OpHolePunchRequest client→server: <target ID 4><requester UDP port 2>
//	OpHolePunchInfo    server→both:   <peer IP 4><peer TCP 2><peer UDP 2><peer hash 16><role 1>
//	                   <peer ID 4><peer crypt 1>[<own IP 4><own UDP 2>[<peer IPv6 16><peer UDP6 2>]]
//	OpHolePunchFail    server→client: <target ID 4><reason 1> (HolePunchFail*)
const (
	OpHolePunchRequest uint8 = 0x60
	OpHolePunchInfo    uint8 = 0x61
	OpHolePunchFail    uint8 = 0x62
)

// HolePunchFail* are the OpHolePunchFail reasons, ed2k-server's values.
const (
	HolePunchFailNotConnected uint8 = 1
	// HolePunchFailHighID: the target needs no punch, the requester can connect.
	HolePunchFailHighID uint8 = 2
	// HolePunchFailBadRequest: the request names the requester itself.
	HolePunchFailBadRequest uint8 = 3
	// HolePunchFailNoUDP: no UDP port is known for the target.
	HolePunchFailNoUDP uint8 = 4
	// HolePunchFailNoIPv4: one side has no IPv4 endpoint, and the two share no IPv6.
	HolePunchFailNoIPv4 uint8 = 5
)

// OpNatWake is the PR_NAT TCP wake-up (docs/pr-nat-rendezvous-spec.md): server→client
// on the eD2K session, payload <families 1> (NatWakeIPv4 | NatWakeIPv6). The client
// answers with one PR_NAT REGISTER per family. Sent only to a session that set
// SrvCapNatWake. 0x46 is free in eMule, eMuleQt, aMule, Lugdunum and ed2k-server; it
// avoids 0x39-0x3d (old chat), 0x43 (OP_USERS_LIST) and ed2k-server's 0x60-0x63.
// eMule and eMuleQt log an unknown server opcode and carry on.
const OpNatWake uint8 = 0x46

// OpCallbackReqdIPv6 is OP_IPV6_CALLBACKREQUESTED, the IPv6 form of
// OP_CALLBACKREQUESTED (0x35). The server sends it to a firewalled target that
// opted in with OpIPv6CallbackOptIn, in answer to an OpIPv6CallbackRequest, so the
// target dials a LowID requester's verified IPv6. Payload <ipv6:16><port:2 LE>,
// then <crypt options:1><user hash:16> when both clients support obfuscation, as in
// 0x35; a parser that reads 18 bytes still works. 0x26 is free across every
// surveyed eMule tree. See docs/ipv6-client-implementation-spec.md §8.
const OpCallbackReqdIPv6 uint8 = 0x26

// OpIPv6CallbackRequest is OP_IPV6_CALLBACK_REQUEST, client→server after login:
// <target LowID:4 LE>. A LowID requester whose IPv6 passed the dial-back asks the
// server to send the target OpCallbackReqdIPv6. Refused with the 5-byte
// OP_CALLBACK_FAIL <target LowID:4 LE><reason:1> (IPv6CallbackRefused*). The value
// and the rules are ed2k-server's (andrey23127/ed2k-server#62, ModderMule/eNode-go#2).
const OpIPv6CallbackRequest uint8 = 0x64

// OpIPv6CallbackOptIn is OP_IPV6_CALLBACK_OPTIN, client→server after login: empty
// (opt in) or one feature byte whose bit 0 (IPv6CallbackBit) opts in when set and
// out when clear. Only a client that sent it is named as an OpCallbackReqdIPv6
// target: CT_MOD_IP_V6 alone does not prove it can handle 0x26 (eMuleAI cannot).
// Ignored unless the session's OP_SERVERIDENT carried TagIPv6Callback. No reply.
const OpIPv6CallbackOptIn uint8 = 0x65

// OpIPv6Update is ed2k-server's OP_IPV6_UPDATE (issue #34), client→server after
// login: <ipv6 16>, the client's new public IPv6, or 16 zero bytes to withdraw it.
// No reply; the dial-back verdict arrives in a fresh OP_SERVERIDENT (TagIPv6Status).
// Accepted only from a server that set FlagIPv6Update. A repeat of an address whose
// dial-back failed dials it again (ed2k-server 0.9.90, andrey23127/ed2k-server#60),
// within maxIPv6Dials in a burst, one given back every ipv6DialRefill. See docs/ipv6-client-implementation-spec.md §2a.
const OpIPv6Update uint8 = 0x63

// OpRecheckFirewall is client→server, after login: <tcpPort uint16 LE>, or empty / 0
// for the session's current port. The server re-tests the port on the existing
// session and answers with a fresh OP_IDCHANGE: HighID if now reachable, else the
// current LowID. Advertised by FlagFirewallRecheck. 0x27 continues 0x24-0x26 and is
// free in MFC eMule, eMuleAI, aMule, Lugdunum and ed2k-server.
const OpRecheckFirewall uint8 = 0x27

// SentinelIPv6ID is the ClientID value that marks an IPv6-only source inside the
// classic OP_FOUNDSOURCES list: eMule reads 0xffffffff and then consumes 16 raw
// in6_addr bytes that follow the port (and, for _OBFU, the crypt fields). Only
// emitted to a session known to parse it — see the gating rule in the plan.
const SentinelIPv6ID uint32 = 0xffffffff

const (
	OpNatSync       uint8 = 0xe1
	OpNatPing       uint8 = 0xe2
	OpNatRegisterEx uint8 = 0xe3
	OpNatRegister   uint8 = 0xe4
	OpNatFailed     uint8 = 0xe5
	OpNatKeepAlive  uint8 = 0xe6
	OpNatSyncEx     uint8 = 0xe7
	OpNatReping     uint8 = 0xe8
	OpNatSync2      uint8 = 0xe9
	OpNatData       uint8 = 0xea
	OpNatAck        uint8 = 0xeb
	OpNatRst        uint8 = 0xef
)

// IPv6 NAT-traversal opcodes (eNode-go extension). These are the widened forms of
// the register-ack and the peer-sync used to hole-punch between two firewalled
// IPv6 peers — the v6 analogue of the classic IPv4 LowID↔LowID hole-punch. They
// live in the free PR_NAT (0xf1) opcode space above the classic high-water mark
// (0xeb, plus 0xef for RST) and are only ever interpreted after the 0xf1 protocol
// byte, so they never collide with the PR_ED2K opcodes 0x24/0x25/0x26. See
// docs/ipv6-client-implementation-spec.md §9.
const (
	OpNatRegisterIPv6 uint8 = 0xec // server→client REGISTER ack: [port:2 BE][ipv6:16]
	OpNatSyncIPv6     uint8 = 0xed // server→client: [ipv6:16][port:2 BE][hash:16][connAck:4][version:1]
)

const (
	TypeHash   uint8 = 0x01
	TypeString uint8 = 0x02
	TypeUint32 uint8 = 0x03
	TypeFloat  uint8 = 0x04
	TypeBool   uint8 = 0x05
	// TypeBoolArray is read only to be skipped (MFC CTag does the same).
	TypeBoolArray uint8 = 0x06
	TypeBlob      uint8 = 0x07
	TypeUint16    uint8 = 0x08
	TypeUint8     uint8 = 0x09
	TypeBsob      uint8 = 0x0a
	TypeUint64    uint8 = 0x0b
	TypeTags      uint8 = 0x0f
)

const (
	PsNew              = 1
	PsReady            = 2
	PsWaitingData      = 3
	PsCryptNegotiating = 4
)

// MaxTCPPacketSize bounds the payload size a peer may declare in a TCP packet
// header. Without it, the 4-byte size field is allocated verbatim, so a 6-byte
// header can reserve ~4 GiB. eMule applies the same ceiling and drops the
// connection past it: see src/core/net/EMSocket.cpp, kMaxReadBuffer / kErrTooBig.
const MaxTCPPacketSize = 2_000_000

// maxHelloAnswerBytes caps what the firewall probe will accumulate from the
// peer it is probing.
//
// Defence in depth, not the primary bound: while readHelloAnswer rejects a
// declared size above MaxTCPPacketSize, every packet completes and is consumed
// once 5+size bytes arrive, so the reassembly buffer cannot exceed roughly
// MaxTCPPacketSize plus one read. This ceiling only matters if that size check
// is ever relaxed — which is exactly when it would be missed.
const maxHelloAnswerBytes = 4 * MaxTCPPacketSize

const (
	CsNone        = 0
	CsUnknown     = 1
	CsNegotiating = 4
	CsEncrypting  = 5
)

const (
	TagName            uint8 = 0x01
	TagSize            uint8 = 0x02
	TagType            uint8 = 0x03
	TagFormat          uint8 = 0x04
	TagVersion         uint8 = 0x11
	TagVersion2        uint8 = 0x91
	TagPort            uint8 = 0x0f
	TagDescription     uint8 = 0x0b
	TagDynIP           uint8 = 0x85
	TagSources         uint8 = 0x15
	TagCompleteSources uint8 = 0x30
	TagMuleVersion     uint8 = 0xfb
	TagFlags           uint8 = 0x20
	TagRating          uint8 = 0xf7
	TagSizeHi          uint8 = 0x3a
	TagMediaArtist     uint8 = 0xd0
	TagMediaAlbum      uint8 = 0xd1
	TagMediaTitle      uint8 = 0xd2
	TagMediaLength     uint8 = 0xd3
	TagMediaBitrate    uint8 = 0xd4
	TagMediaCodec      uint8 = 0xd5
	TagSearchTree      uint8 = 0x0e
	TagEmuleUDPPorts   uint8 = 0xf9
	TagEmuleOptions1   uint8 = 0xfa
	TagEmuleOptions2   uint8 = 0xfe
	TagAuxPortsList    uint8 = 0x93
	// TagModVersion is CT_MOD_VERSION, the mod's name in a client-to-client hello
	// (srchybrid/BaseClient.cpp:415). A client never sends it to a server at login;
	// the server only sees it in the OP_HELLOANSWER to its dial-back probe.
	TagModVersion uint8 = 0x55
	// IPv6 MOD tags, allocated by eMuleAI (Opcodes.h) and reused here verbatim.
	// CT_MOD_IP_V6 carries a client's public IPv6 as a 16-byte HASH tag in
	// OP_LOGINREQUEST; CT_MOD_SVR_IP_V6 carries the server's own IPv6 as a HASH tag
	// in OP_SERVERIDENT.
	TagModIPv6    uint8 = 0xae
	TagModSvrIPv6 uint8 = 0xaf
	// TagModYourIP is CT_MOD_YOUR_IP, already allocated by eMuleAI (Opcodes.h:585)
	// for "the address I see you coming from" — a uint32 for an IPv4 peer, a 16-byte
	// HASH for an IPv6 one, written into the client-to-client hello
	// (UpDownClient.cpp:1195-1201). eNode-go emits the HASH form in OP_SERVERIDENT so
	// a client learns which of its addresses actually reached the server; with RFC
	// 4941 temporary addresses and multiple prefixes it cannot know that locally.
	// Only ever the observed peer address, never an echo of the client's own
	// CT_MOD_IP_V6 claim. See docs/ipv6-client-implementation-spec.md §3a.
	TagModYourIP uint8 = 0xad
	// TagNatPort is an eNode-go OP_SERVERIDENT extension: the server's NAT-rendezvous
	// UDP port as a uint16, so a client learns where to REGISTER/SYNC2 without
	// assuming the default 2004. 0x9D is free across the ST_* server-tag, CT_* client
	// -tag and OP_* opcode namespaces in both surveyed C++ trees (ST_ tags end at
	// 0x98, CT_ tags start at 0xA0); eMule's OP_SERVERIDENT tag loop consumes unknown
	// name-IDs without disconnecting. Emitted whenever FlagNatRendezvous (0x40000) or
	// FlagNatWake (0x200000) is set. See docs/ipv6-client-implementation-spec.md §9.
	TagNatPort uint8 = 0x9d
	// TagIPv6Status is an eNode-go OP_SERVERIDENT extension: an IPv6Status* bitfield
	// (uint8) telling the session what the server knows about its IPv6 — whether it
	// holds one, whether that address is treated as reachable, and whether that
	// verdict came from a real dial-back. Complements TagModYourIP: reflection only
	// happens on a v6-connected session, whereas this reaches a v4-connected client
	// that advertised CT_MOD_IP_V6 and would otherwise never learn whether it is
	// being published as a v6 source. 0xAB is free across the ST_*, CT_* and OP_*
	// namespaces in both surveyed C++ trees. See docs/ipv6-client-implementation-spec.md §3a.
	TagIPv6Status uint8 = 0xab
	// TagIPv6Callback is ed2k-server's ST_IPV6_CALLBACK (andrey23127/ed2k-server#62):
	// a uint8 feature byte in OP_SERVERIDENT, bit 0 (IPv6CallbackBit) offering the
	// IPv6 callback (OpIPv6CallbackRequest / OpIPv6CallbackOptIn). Sent only to a
	// v6-capable session while the server dials IPv6 addresses back. ed2k-server's
	// value; eMuleQt also uses 0xAA for CT_MOD_MISCOPTIONS, a client-hello tag, which
	// never meets an OP_SERVERIDENT tag.
	TagIPv6Callback uint8 = 0xaa
	// TagServerUDPFlags is eMule's ST_UDPFLAGS (srchybrid/Opcodes.h), the server's UDP
	// flag word. ed2k-server sends it in OP_SERVERIDENT so a client learns 0x100000
	// (FlagForeignCallback) at login; the same word as the status reply.
	TagServerUDPFlags uint8 = 0x92
	// TagNatToken is ed2k-server's ST_NATT_TOKEN (andrey23127/ed2k-server#40): 16
	// random bytes per login, sent over the session's TCP only. A 0x9F that proves it
	// (TagNatProof) is believed from any address. eNode-go extension: the same token
	// sent back as a tag of OP_LOGINREQUEST with the same hash takes that live session
	// over once accepted, from any address or family (sessiontakeover.go). Free as a
	// login tag in eMule, eMuleAI, MorphXT and ed2k-server, which ignores it there.
	TagNatToken uint8 = 0xac
	// TagNatProof is ed2k-server's ST_NATT_PROOF, uint32 natProofVersion: the session
	// may send the 36-byte proof form of OpNatKeepalive.
	TagNatProof uint8 = 0xa9
	// TagNattIPv6 is ed2k-server's ST_NATT_IPV6 (andrey23127/ed2k-server#69), a uint8 of
	// NattIPv6* bits, sent with TagNatToken by a server that announces its own IPv6. Also
	// in the extended OP_SERVER_DESC_RES, with TagModIPv6, when NattIPv6Foreign is set.
	TagNattIPv6 uint8 = 0xa7
	// TagMetaAPI* are the enode.meta.v1 OP_SERVERIDENT discovery tags: where the
	// client-facing Meta API (docs/meta-api.md) listens, which contract version it
	// serves, and optionally the SPKI pin of its certificate. Values are the
	// contract's ST_META_API* (github.com/ModderMule/enodemeta/tags), pinned by a test.
	// 0x9C/0x9E/0x9F collide with no ST_* or CT_* tag in either surveyed C++ tree
	// (only with unrelated OP_* opcodes), and eMule's OP_SERVERIDENT tag loop skips
	// an unknown string or uint32 tag. Emitted only when metaApi.enabled is on.
	TagMetaAPIFingerprint uint8 = 0x9c
	TagMetaAPI            uint8 = 0x9e
	TagMetaAPIVersion     uint8 = 0x9f
)

// TagServerSearch and TagServerSearchFingerprint are string tags in the extended
// OP_SERVER_DESC_RES that tell another server where the server-to-server search
// service is, and the SPKI pin of its certificate. They go in the description
// reply because servers never log into each other: it is what one already asks of
// another. Values are the contract's ST_SERVER_SEARCH* (enodemeta/tags), pinned by
// a test. Both client trees walk that tag list by name id and skip one they do not
// know (srchybrid/UDPSocket.cpp:457-485, eMuleQt core/server/ServerList.cpp).
// Emitted only when serverSearch.mode is "gossip".
const (
	TagServerSearch            uint8 = 0xa0
	TagServerSearchFingerprint uint8 = 0xa1
)

// TagEd3k is 0xE3 in two tag spaces (the ed3k spec, docs/ed2k-tags.md §2):
//
//   - ST_ED3K, a string tag in OP_SERVERIDENT and in the extended OP_SERVER_DESC_RES:
//     the server's ed3k index node as an ed3k:node?id=…&ep=… link, so that clients
//     and other servers find it. Emitted only when ed3k.enabled is on.
//   - CT_ED3K, a 16-byte hash tag in OP_LOGINREQUEST: the client's ed3k node ID,
//     which lets the server pair a user hash with a node ID.
//
// 0xE3 is free in the server-tag and login-tag spaces of every surveyed client and
// server tree (spec docs/ed2k-tags.md §3); it is also PrED2K and OpNatRegisterEx
// here, which are other namespaces. Both client trees skip a tag they do not know.
const TagEd3k uint8 = 0xe3

// TagMeta* are the FT_META_* search-result tags of the enode.meta.v1 contract, carried
// by a row that stands for a torrent, Usenet or web release (docs/meta-search.md). The
// 0x60-0x6F block is free in every surveyed eMule tree; the values are pinned against
// github.com/ModderMule/enodemeta/tags by a test so the two cannot drift. 0x66 is
// reserved by the contract and never emitted.
const (
	TagMetaKind      uint8 = 0x60
	TagMetaVersion   uint8 = 0x61
	TagMetaFileIndex uint8 = 0x62
	TagMetaFilePath  uint8 = 0x63
	TagMetaTotalSize uint8 = 0x64
	TagMetaID        uint8 = 0x65
	TagMetaSeeders   uint8 = 0x67
	TagMetaPeers     uint8 = 0x68
	TagMetaAge       uint8 = 0x69
	TagMetaIndexer   uint8 = 0x6a
	TagMetaFlags     uint8 = 0x6b
	TagMetaMagnet    uint8 = 0x6c
)

// TagMetaNetwork (FT_META_NETWORK) marks a native row: a real eD2K file, with its own
// MD4 in the hash slot, that a catalogue daemon found on another network. It is a
// uint8 and the row's only meta tag. TagMetaKind must not go with it: an eMuleQt that
// knows the meta rows drops a row whose kind tag its hash cannot back. Both eMule
// trees keep an unknown numeric tag of a known type and ignore it, so a client that
// does not know this one has an ordinary file.
const (
	TagMetaNetwork uint8 = 0x6d
	// MetaNetworkKad is TagMetaNetwork's value for a file found on the Kad network.
	MetaNetworkKad uint8 = 3
	// MetaNetworkWeb is its value for an eD2K file a web page offered.
	MetaNetworkWeb uint8 = 5
)

// NattIPv6* are the bits of TagNattIPv6.
const (
	// NattIPv6Keepalive: a proof OpNatKeepalive is taken over IPv6 and OpHolePunchInfo
	// carries the peer's IPv6 endpoint when both sides sent one.
	NattIPv6Keepalive uint8 = 0x01
	// NattIPv6Obfuscated: obfuscated UDP works over IPv6, with the key in the status
	// reply bound to the client's /64 (deriveUDPKey).
	NattIPv6Obfuscated uint8 = 0x02
	// NattIPv6Foreign: the foreign callback (FlagForeignCallback) also works over IPv6
	// (ModderMule/eNode-go#5, andrey23127/ed2k-server#70). Only with NattIPv6Obfuscated.
	NattIPv6Foreign uint8 = 0x04
)

// ForeignIPv6PeerID is the peer ID in the OpHolePunchInfo that wakes the target of a
// foreign IPv6 callback, ed2k-server's FOREIGN_V6_PEER_ID. Not 0: eMuleQt can match that
// to a request of its own.
const ForeignIPv6PeerID uint32 = 0xffffffff

// IPv6CallbackBit is IPV6CB_CALLBACK, bit 0 of the TagIPv6Callback feature byte and
// of the OpIPv6CallbackOptIn payload.
const IPv6CallbackBit uint8 = 0x01

// IPv6CallbackRefused* are the reason bytes of the 5-byte OP_CALLBACK_FAIL that
// answers an OpIPv6CallbackRequest, ed2k-server's values (#62). Every refusal lets
// the requester go on to the hole punch at once. A classic OP_CALLBACKREQUEST is
// refused with the same form, using 5, 7 and 8 only (ed2k-server#63).
const (
	// IPv6CallbackRefusedNotOffered: the callback is off, the server is not dialling
	// IPv6 back, or the requester never announced IPv6.
	IPv6CallbackRefusedNotOffered uint8 = 1
	// IPv6CallbackRefusedRequesterHighID: a HighID requester has the classic 0x1C.
	IPv6CallbackRefusedRequesterHighID uint8 = 2
	// IPv6CallbackRefusedRequesterNotVerified: the requester's IPv6 has not passed
	// the dial-back (ST_IPV6_STATUS is not 0x07).
	IPv6CallbackRefusedRequesterNotVerified uint8 = 3
	// IPv6CallbackRefusedSelfTarget: the request names the requester itself.
	IPv6CallbackRefusedSelfTarget uint8 = 4
	// IPv6CallbackRefusedTargetGone: no logged-in session holds that LowID.
	IPv6CallbackRefusedTargetGone uint8 = 5
	// IPv6CallbackRefusedTargetNotOptedIn: the target sent no OpIPv6CallbackOptIn.
	IPv6CallbackRefusedTargetNotOptedIn uint8 = 6
	// IPv6CallbackRefusedTargetUnreachable: the target's connection took no frame.
	IPv6CallbackRefusedTargetUnreachable uint8 = 7
	// IPv6CallbackRefusedRateLimited: the requester used up its relay allowance.
	IPv6CallbackRefusedRateLimited uint8 = 8
)

// IPv6Status* are the bits of the TagIPv6Status (0xab) bitfield. Unset bits mean
// "no", never "unknown" — the tag is omitted entirely when the server has no
// verdict to report, so a client that sees it can trust every bit.
const (
	// IPv6StatusHave is set when the server holds a public IPv6 for this session,
	// from the CT_MOD_IP_V6 login tag or from a v6 connection.
	IPv6StatusHave uint8 = 0x01
	// IPv6StatusReachable is set when that address is treated as reachable on the
	// client's advertised port, i.e. the client is published as an IPv6 source.
	IPv6StatusReachable uint8 = 0x02
	// IPv6StatusProbed is set when the reachability verdict came from an actual
	// dial-back rather than a trust default (tcp.probeIPv6 turned off). A session
	// that arrived over IPv6 is dialled back like any other: the connection proves
	// only outbound reachability. Without this bit a client must not report
	// "verified" to its user.
	IPv6StatusProbed uint8 = 0x04
)

const (
	ValPartialID    uint32 = 0xfcfcfcfc
	ValPartialPort  uint16 = 0xfcfc
	ValCompleteID   uint32 = 0xfbfbfbfb
	ValCompletePort uint16 = 0xfbfb
)

const (
	FlagZlib      uint32 = 0x0001
	FlagIPInLogin uint32 = 0x0002
	FlagAuxPort   uint32 = 0x0004
	FlagNewTags   uint32 = 0x0008
	FlagUnicode   uint32 = 0x0010
	// FlagRelatedSearch is SRV_TCPFLG_RELATEDSEARCH (srchybrid/Server.h:40): the server
	// answers `related::HASH` searches. eMule and eMuleQt offer "Search related files"
	// only on a server that sets it; Lugdunum's TCP word 0x17f9 includes it.
	FlagRelatedSearch uint32 = 0x0040
	FlagLargeFiles    uint32 = 0x0100
	FlagSupportCrypt  uint32 = 0x0200
	FlagRequestCrypt  uint32 = 0x0400
	FlagRequireCrypt  uint32 = 0x0800
	FlagUdpExtSources uint32 = 0x0001
	FlagUdpExtFiles   uint32 = 0x0002
	FlagUdpExtSrc2    uint32 = 0x0020
	FlagUdpObfusc     uint32 = 0x0200
	FlagTcpObfusc     uint32 = 0x0400
	// FlagIPv6 advertises IPv6 support in the SRV_TCPFLG_* / SRV_UDPFLG_* word.
	// No MFC eMule tree defines any server flag >= 0x1000, but two others do:
	// Lugdunum eserver advertises 0x1000 for its NAT callback (its TCP word is
	// 0x17f9), which NeoLoader reads along with 0x2000 for IPv6, and ed2kNET uses
	// 0x1000/0x2000 unofficially (chacha20/aes256). 0x4000 is the first clean bit.
	// Clients ignore unknown bits, so this is display/verify metadata.
	FlagIPv6 uint32 = 0x4000
	// FlagNatCallback is Lugdunum's SRV_TCPFLG_NATTRAVERSAL / SRV_UDPFLG_NATTRAVERSAL:
	// this server answers the UDP 0xa6 NAT callback (OpNatCallbackRequest). Set only
	// when natTraversal.lugdunumCallback is on. Clients use the callback only when this
	// bit is set and OP_IDCHANGE is 24 bytes long.
	FlagNatCallback uint32 = 0x1000
	// FlagNatRendezvous (TCP word only) advertises PR_NAT hole-punch rendezvous for
	// clients logged in to this server; set when natTraversal.enabled. It no longer
	// pairs clients of other servers (aMule, andrey23127/ed2k-server#40): a cross-server
	// LowID callback uses FlagForeignCallback. Was 0x8000 until 2026-10-20; moved off
	// ed2k-server's OP_IPV6_UPDATE bit. Taken on the public network: 0x05DD, 0x1000
	// (Lugdunum NAT callback), 0x4000 (IPv6), 0x8000 (ed2k-server IPv6 update), 0x10000
	// (meta search), 0x20000 (FlagHolePunch), 0x80000 (FlagServerSearch),
	// 0x100000 (FlagHolePunchExt; in the UDP word FlagForeignCallback), 0x400000 (ed2k-server IPV6_PROBE).
	// New eNode-go bits go above 0x200000 (FlagNatWake, FlagFirewallRecheck below).
	FlagNatRendezvous uint32 = 0x40000
	// FlagIPv6Update (TCP word) is ed2k-server's bit for "OP_IPV6_UPDATE accepted"
	// (issue #34). Set with ipv6.publishSources.
	FlagIPv6Update uint32 = 0x8000
	// FlagIPv6Probe (TCP word) is ed2k-server's IPV6_PROBE (issue #43): the server dials
	// a client's IPv6 back before it publishes it. Set with ipv6.publishSources and
	// ipv6.probeReachability. aMule sends an unproved address only to a server that
	// sets it, and then in OP_IPV6_UPDATE rather than the login tag.
	FlagIPv6Probe uint32 = 0x400000
	// FlagNatWake advertises the PR_NAT TCP wake-up (OpNatWake): this server wakes a
	// logged-in PR_NAT target that has no registration, so a client that set
	// SrvCapNatWake needs no standing PR_NAT keepalive. Set on the TCP and UDP words
	// when natTraversal.enabled and natTraversal.tcpWake are on. 0x200000 was the
	// first bit free everywhere (ed2k-server README bit table, 2026-10-25).
	FlagNatWake uint32 = 0x200000
	// FlagFirewallRecheck (TCP word) advertises OpRecheckFirewall; set while
	// tcp.firewallRecheck is on. 0x400000 is ed2k-server's IPV6_PROBE (FlagIPv6Probe).
	FlagFirewallRecheck uint32 = 0x800000
	// FlagForeignCallback (UDP word only) advertises ed2k-server's hole-punch extension
	// including requests from clients logged in elsewhere (andrey23127/ed2k-server#40):
	// such a client sends obfuscated UDP 0xA6 <target LowID><0>[<crypt>], we wake the
	// target with TCP 0x37 and answer the requester with UDP 0xA7 once the target's
	// OpNatKeepalive arrives (or after 3 s with its last known port). Same number as
	// the login bit SrvCapHolePunchExt. Sent in every status reply, probes included.
	// Was 0x400000 until 2026-10-26. See docs/lugdunum-nat-callback.local.md.
	FlagForeignCallback uint32 = 0x100000
	// FlagHolePunch (TCP word only) is ed2k-server's LOWID_HOLEPUNCH: OpHolePunchRequest
	// is answered (holepunch.go). Set with natTraversal.holePunch.
	FlagHolePunch uint32 = 0x20000
	// FlagHolePunchExt (TCP word only) is ed2k-server's hole-punch extension
	// (andrey23127/ed2k-server#39): the target is woken with TCP 0x37 first, so both
	// sides get its fresh port. Same number as FlagForeignCallback in the UDP word.
	FlagHolePunchExt uint32 = 0x100000
	// FlagMetaSearch advertises that search answers may carry torrent/Usenet/web rows
	// (FT_META_* tags, docs/meta-search.md). 0x10000 is the next clean bit above
	// 0x8000; clients ignore unknown bits. Set on both the TCP and UDP word
	// when a catalogue daemon is configured.
	FlagMetaSearch uint32 = 0x10000
	// FlagServerSearch is the contract's bit (enodemeta/tags) for "this server offers
	// server-to-server search" (docs/server-search.md). It is reserved and not sent:
	// the ST_SERVER_SEARCH tags alone are the advertisement. (An earlier note here
	// said eserver 17.14 empties its peer lists for a peer that sets this bit. That
	// was wrong: eserver ignores unknown UDP flag bits, docs/server-gossip.md §8.)
	// Was 0x20000 until 2026-10-20; moved off ed2k-server's LowID hole-punch bit and
	// above FlagNatRendezvous (0x40000).
	FlagServerSearch uint32 = 0x80000
	// SrvCapMetaSearch is the client's CT_SERVER_FLAGS login bit asking for meta rows;
	// SrvCapUDPMetaSearch is the same request in OP_GLOBSEARCHREQ3's
	// CT_SERVER_UDPSEARCH_FLAGS tag (0x0e, decoded under TagSearchTree's name).
	// Both only matter when metaSearch.advertiseToLegacyClients is off.
	// SrvCapUDPNoMeta in the same UDP tag declines every catalogue row (torrent,
	// Usenet, web, Kad, other servers' files) whatever else is set: eMuleQt sends it
	// in a global search once enough servers have sent it those rows
	// (enodemeta ingest-contract.md amendment 29).
	// The login bit has the same value as FlagMetaSearch. It was 0x2000 until
	// 2026-10; 0x1000 and 0x2000 belong to Lugdunum's NAT callback and NeoLoader's
	// IPv6 bit (docs/lugdunum-nat-callback.local.md), so neither is read here.
	SrvCapMetaSearch    uint32 = 0x10000
	SrvCapUDPMetaSearch uint32 = 0x02
	SrvCapUDPNoMeta     uint32 = 0x04
	// SrvCapNatTraversal is the client's CT_SERVER_FLAGS login bit for Lugdunum's NAT
	// callback. With natTraversal.lugdunumCallback on, a LowID client that sets it gets
	// an odd LowID and may be named as a callback target; every other LowID is even.
	SrvCapNatTraversal uint32 = 0x1000
	// SrvCapNatWake is the client's CT_SERVER_FLAGS login bit for the PR_NAT wake-up:
	// "wake me with OpNatWake, I keep no standing registration". Same value as
	// FlagNatWake, as ed2k-server pairs its 0x100000 bits.
	SrvCapNatWake uint32 = 0x200000
	// SrvCapHolePunchExt is ed2k-server's hole-punch extension login bit
	// (andrey23127/ed2k-server#39): after a TCP 0x37 the client bursts UDP
	// OpNatKeepalive to the server. A foreign callback target with it gets the
	// requester an 0xa7 and a NAT-T token at login; without it the target only dials.
	SrvCapHolePunchExt uint32 = 0x100000
)

const (
	ENodeVersionStr = "v0.5.45"
	ENodeVersionInt = 0x00000003
	ENodeName       = "eNode-go"

	// GossipCompatVersion is a protocol-compatibility claim, not our own version, and it
	// is load-bearing. Lugdunum eserver parses the ST_VERSION (0x91) tag of our
	// OP_SERVER_DESC_RES with sscanf("%d.%d") and refuses to flag a peer `working` below
	// 17.7 — silently, with no log line. A non-working peer is absent from its server.met
	// and from BOTH of its peer-list replies, so without this we are invisible to every
	// client and every server behind a real eserver. See docs/server-gossip.md §3 and
	// docs/interop-docker-tests.md §5.
	GossipCompatVersion = "17.15"

	// GossipVersionStr is what that tag actually carries: "17.15 (eNode-go v0.1.0)".
	// eserver's sscanf stops at the space and ignores the rest; eMule displays the whole
	// string in its server-list Version column, so the part eserver ignores is where we
	// say who we really are. Concatenated from the constants above rather than spelled
	// out, so a release bump of ENodeVersionStr carries here with nothing to remember —
	// scripts/publish-release.sh checks that this stays true.
	GossipVersionStr = GossipCompatVersion + " (" + ENodeName + " " + ENodeVersionStr + ")"

	// LoginVersionStr is what follows "server version " in the TCP login line:
	// "eNode-go v0.1.0 (17.15)", the same facts as GossipVersionStr with the name first.
	// eMule lets this line overwrite the version it got over UDP, and srchybrid runs
	// _stscanf("%u.%u") on it first: a leading number would make it show a bare "17.15"
	// and drop our name (ServerSocket.cpp:180-181). So the name must lead here, while
	// eserver's gate needs the number to lead over UDP; the two cannot be one string.
	LoginVersionStr = ENodeName + " " + ENodeVersionStr + " (" + GossipCompatVersion + ")"
)

// msgStorageUnavailable is the server message of a login refused because the
// database stopped answering (storage.guard). Without it the client sees a server
// that drops it for no stated reason.
const msgStorageUnavailable = "ERROR : The server's database is temporarily unavailable. Please try again in a few minutes."

// msgStorageBusy is the server message of a login refused because the database was
// busy: no slot came free within storage.guard.slotWaitMs, as in a reconnect burst.
const msgStorageBusy = "ERROR : The server is busy. Please try again in a minute."
