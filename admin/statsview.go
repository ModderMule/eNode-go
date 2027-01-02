package admin

// StatsView is the server's counters since it started, as the Stats tab shows them. They
// are kept in memory only.
type StatsView struct {
	UptimeSeconds int64 `json:"uptimeSeconds"`

	TCP        TrafficView `json:"tcp"`
	UDP        TrafficView `json:"udp"`
	UDPDropped uint64      `json:"udpDropped"`

	Sessions  SessionsView  `json:"sessions"`
	Searches  QueriesView   `json:"searches"`
	Sources   QueriesView   `json:"sources"`
	Files     FilesStats    `json:"files"`
	Callbacks CallbackStats `json:"callbacks"`

	TCPRequests []CounterRow `json:"tcpRequests"`
	UDPRequests []CounterRow `json:"udpRequests"`

	HolePunch HolePunchView `json:"holePunch"`
	// NAT is the PR_NAT rendezvous, null while it is off.
	NAT *NATView `json:"nat"`
}

// TrafficView is one transport's traffic, IP and TCP/UDP headers not included. PacketsIn
// of TCP is eD2K requests, of UDP datagrams.
type TrafficView struct {
	BytesIn    uint64 `json:"bytesIn"`
	BytesOut   uint64 `json:"bytesOut"`
	PacketsIn  uint64 `json:"packetsIn"`
	PacketsOut uint64 `json:"packetsOut"`
}

// SessionsView is the connections and logins.
type SessionsView struct {
	Online           int          `json:"online"`
	Peak             int          `json:"peak"`
	PeakAt           string       `json:"peakAt"`
	Open             int          `json:"open"`
	Connections      uint64       `json:"connections"`
	Logins           uint64       `json:"logins"`
	LoginsLowID      uint64       `json:"loginsLowId"`
	LoginsIPv6       uint64       `json:"loginsIPv6"`
	LoginsObfuscated uint64       `json:"loginsObfuscated"`
	Ended            uint64       `json:"ended"`
	MeanSeconds      int64        `json:"meanSeconds"`
	Closed           []CounterRow `json:"closed"`
}

// QueriesView is searches or source requests: asked, those without a result, and rows sent.
type QueriesView struct {
	TCP QueryCounts `json:"tcp"`
	UDP QueryCounts `json:"udp"`
	// Time is how long a search took; null for source requests, which are not timed.
	Time *Histogram `json:"time,omitempty"`
}

// QueryCounts is one transport's share of a QueriesView.
type QueryCounts struct {
	Asked uint64 `json:"asked"`
	Empty uint64 `json:"empty"`
	Rows  uint64 `json:"rows"`
}

// FilesStats is the file records clients offered, repeats included, and those passed on
// to the index.
type FilesStats struct {
	Offered uint64 `json:"offered"`
	Indexed uint64 `json:"indexed"`
}

// CallbackStats is the callbacks to LowID clients. Foreign ones come from clients of other
// servers: Fresh got the endpoint the target just proved, Old the last one known.
type CallbackStats struct {
	Forwarded    uint64 `json:"forwarded"`
	Refused      uint64 `json:"refused"`
	ForeignWoken uint64 `json:"foreignWoken"`
	ForeignFresh uint64 `json:"foreignFresh"`
	ForeignOld   uint64 `json:"foreignOld"`
}

// CounterRow is one named counter.
type CounterRow struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

// Histogram is a distribution of durations. MeanMs and MaxMs are 0 when not measured.
type Histogram struct {
	Buckets []CounterRow `json:"buckets"`
	Total   uint64       `json:"total"`
	MeanMs  float64      `json:"meanMs"`
	MaxMs   float64      `json:"maxMs"`
}

// HolePunchView is the coordinated LowID hole punch (0x60 to 0x62). The server does not
// learn whether the peers connected.
type HolePunchView struct {
	Requests uint64 `json:"requests"`
	Repeats  uint64 `json:"repeats"`
	// Pairs is the distinct rounds coordinated, PairsIPv6 those also given IPv6 endpoints.
	Pairs     uint64 `json:"pairs"`
	PairsIPv6 uint64 `json:"pairsIPv6"`
	Woken     uint64 `json:"woken"`
	WakeFresh uint64 `json:"wakeFresh"`
	WakeTimed uint64 `json:"wakeTimedOut"`
	Resends   uint64 `json:"resends"`
	// Moved is resends with another endpoint than the copy before, Lost rounds whose
	// requester or target left before the last copy.
	Moved   uint64       `json:"moved"`
	Lost    uint64       `json:"lost"`
	Refused []CounterRow `json:"refused"`
	// EndpointAge is how old each side's endpoint was in the first copy, Announced those
	// with a port the client only named.
	EndpointAge Histogram `json:"endpointAge"`
	Announced   uint64    `json:"announced"`
	WakeTime    Histogram `json:"wakeTime"`
	Queued      Histogram `json:"queued"`
	Skew        Histogram `json:"skew"`
}

// NATView is the PR_NAT rendezvous.
type NATView struct {
	In       []CounterRow `json:"in"`
	Out      []CounterRow `json:"out"`
	Woken    uint64       `json:"woken"`
	Paired   uint64       `json:"wakePaired"`
	Unmet    uint64       `json:"wakeUnmet"`
	WakeTime Histogram    `json:"wakeTime"`
}

// StatsPoint is one point of the history. Every figure but Clients is per minute.
type StatsPoint struct {
	Time       string `json:"time"`
	Clients    uint64 `json:"clients"`
	TCPIn      uint64 `json:"tcpIn"`
	TCPOut     uint64 `json:"tcpOut"`
	UDPIn      uint64 `json:"udpIn"`
	UDPOut     uint64 `json:"udpOut"`
	Datagrams  uint64 `json:"datagrams"`
	Logins     uint64 `json:"logins"`
	Searches   uint64 `json:"searches"`
	SourceAsks uint64 `json:"sourceAsks"`
	HolePunch  uint64 `json:"holePunches"`
}
