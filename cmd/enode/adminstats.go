package main

import (
	"fmt"
	"time"

	"enode/admin"
	"enode/ed2k"
)

// processStart is when this process started, for the Stats tab's averages.
var processStart = time.Now()

func (v *adminViews) Stats() admin.StatsView {
	st := v.runtime.Stats()
	searchTime := histogram(st.SearchTime)
	view := admin.StatsView{
		UptimeSeconds: int64(time.Since(processStart) / time.Second),
		TCP:           admin.TrafficView{BytesIn: st.TCPInBytes, BytesOut: st.TCPOutBytes, PacketsIn: st.TCPInPackets, PacketsOut: st.TCPOutPackets},
		UDP:           admin.TrafficView{BytesIn: st.UDPInBytes, BytesOut: st.UDPOutBytes, PacketsIn: st.UDPInPackets, PacketsOut: st.UDPOutPackets},
		UDPDropped:    st.UDPDropped,
		Sessions: admin.SessionsView{
			Online: st.Clients, Peak: st.PeakClients, Open: st.OpenConnections,
			Connections: st.Connections,
			Logins:      st.Logins, LoginsLowID: st.LoginsLowID, LoginsIPv6: st.LoginsV6, LoginsObfuscated: st.LoginsObf,
			Ended: st.SessionsEnded, MeanSeconds: int64(st.SessionMean / time.Second),
			Closed: counterRows(st.Closed),
		},
		Searches: admin.QueriesView{TCP: admin.QueryCounts(st.TCPSearch), UDP: admin.QueryCounts(st.UDPSearch), Time: &searchTime},
		Sources:  admin.QueriesView{TCP: admin.QueryCounts(st.TCPSources), UDP: admin.QueryCounts(st.UDPSources)},
		Files:    admin.FilesStats{Offered: st.FilesOffered, Indexed: st.FilesIndexed},
		Callbacks: admin.CallbackStats{
			Forwarded: st.CallbacksSent, Refused: st.CallbacksRefused,
			ForeignWoken: st.ForeignWoken, ForeignFresh: st.ForeignFresh, ForeignOld: st.ForeignOld,
		},
		TCPRequests: counterRows(st.TCPRequests), UDPRequests: counterRows(st.UDPRequests),
		HolePunch: holePunchView(st.Punch),
	}
	if !st.PeakClientsAt.IsZero() {
		view.Sessions.PeakAt = admin.FormatTime(st.PeakClientsAt)
	}
	if st.Nat != nil {
		view.NAT = &admin.NATView{
			In: counterRows(st.Nat.In), Out: counterRows(st.Nat.Out),
			Woken: st.Nat.Woken, Paired: st.Nat.Paired, Unmet: st.Nat.Unmet, WakeTime: histogram(st.Nat.WakeTime),
		}
	}
	return view
}

func (v *adminViews) StatsHistory(minutes int) []admin.StatsPoint {
	samples := v.runtime.StatsHistory(minutes)
	out := make([]admin.StatsPoint, 0, len(samples))
	for _, s := range samples {
		out = append(out, admin.StatsPoint{
			Time: admin.FormatTime(s.At), Clients: s.Clients,
			TCPIn: s.TCPIn, TCPOut: s.TCPOut, UDPIn: s.UDPIn, UDPOut: s.UDPOut, Datagrams: s.UDPPacket,
			Logins: s.Logins, Searches: s.Searches, SourceAsks: s.SourceAsks, HolePunch: s.HolePunches,
		})
	}
	return out
}

func holePunchView(p ed2k.PunchView) admin.HolePunchView {
	reasons := [...]string{
		ed2k.HolePunchFailNotConnected: "target not connected",
		ed2k.HolePunchFailHighID:       "target has a HighID",
		ed2k.HolePunchFailBadRequest:   "bad request",
		ed2k.HolePunchFailNoUDP:        "no UDP port known",
		ed2k.HolePunchFailNoIPv4:       "no common address family",
	}
	refused := []admin.CounterRow{}
	for i, name := range reasons {
		if name != "" {
			refused = append(refused, admin.CounterRow{Name: name, Count: p.Refused[i]})
		}
	}
	return admin.HolePunchView{
		Requests: p.Requests, Repeats: p.Repeats, Pairs: p.Pairs, PairsIPv6: p.PairsV6,
		Woken: p.Woken, WakeFresh: p.Fresh, WakeTimed: p.TimedOut,
		Resends: p.Resends, Moved: p.Moved, Lost: p.Lost, Refused: refused,
		EndpointAge: histogram(p.EndpointAge), Announced: p.Announced,
		WakeTime: histogram(p.WakeTime), Queued: histogram(p.Queued), Skew: histogram(p.Skew),
	}
}

// histogram labels each bucket with its upper bound, the open one with "over" the last.
func histogram(h ed2k.HistView) admin.Histogram {
	out := admin.Histogram{
		Buckets: make([]admin.CounterRow, 0, len(h.Counts)), Total: h.Total,
		MeanMs: float64(h.Mean) / 1e6, MaxMs: float64(h.Max) / 1e6,
	}
	for i, n := range h.Counts {
		name := ""
		if i < len(h.Bounds) {
			name = "≤ " + shortDuration(h.Bounds[i])
		} else {
			name = "> " + shortDuration(h.Bounds[len(h.Bounds)-1])
		}
		out.Buckets = append(out.Buckets, admin.CounterRow{Name: name, Count: n})
	}
	return out
}

func shortDuration(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%d ms", d/time.Millisecond)
	case d < time.Minute:
		return fmt.Sprintf("%d s", d/time.Second)
	}
	return fmt.Sprintf("%d min", d/time.Minute)
}

func counterRows(rows []ed2k.NamedCount) []admin.CounterRow {
	out := make([]admin.CounterRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, admin.CounterRow(r))
	}
	return out
}
