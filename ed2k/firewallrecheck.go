package ed2k

import (
	"time"

	"enode/logging"
)

// defaultFirewallRecheckInterval is the least time between two OpRecheckFirewall of
// one session when TCPRuntimeConfig leaves it zero (config tcp.firewallRecheckInterval).
const defaultFirewallRecheckInterval = 120 * time.Second

func (s *ServerRuntime) firewallRecheckInterval() time.Duration {
	if d := s.tcp().FirewallRecheckInterval; d > 0 {
		return d
	}
	return defaultFirewallRecheckInterval
}

// handleRecheckFirewall answers OpRecheckFirewall: <tcpPort uint16 LE>, or empty / 0
// for the current port. The port is dial-tested off this goroutine; the answer is a
// fresh OP_IDCHANGE (promoteSession). Throttled or in flight: no answer.
func (c *tcpClient) handleRecheckFirewall(data *Buffer) {
	if !c.server.tcp().FirewallRecheck {
		logging.Debugf("tcp firewall recheck ignored remote=%s: off", c.remoteHost())
		return
	}
	var port uint16
	switch data.Remaining() {
	case 0:
	case 2:
		port, _ = data.GetUInt16LE()
	default:
		logging.Debugf("tcp firewall recheck ignored remote=%s: payload %d bytes", c.remoteHost(), data.Remaining())
		return
	}
	now := uint32(time.Since(c.connectedAt)/time.Second) + 1
	if c.lastRecheck != 0 && time.Duration(now-c.lastRecheck)*time.Second < c.server.firewallRecheckInterval() {
		logging.Debugf("tcp firewall recheck ignored remote=%s: throttled, last %ds ago", c.remoteHost(), now-c.lastRecheck)
		return
	}
	c.infoMu.Lock()
	busy := c.recheckBusy
	c.recheckBusy = true
	c.infoMu.Unlock()
	if busy {
		logging.Debugf("tcp firewall recheck ignored remote=%s: one in flight", c.remoteHost())
		return
	}
	c.lastRecheck = now
	go c.runFirewallRecheck(port)
}

// runFirewallRecheck decides like the login does (HasHighID, then the dial-back)
// and applies the outcome. A HighID is never demoted: its port only moves to one
// that answered.
func (c *tcpClient) runFirewallRecheck(port uint16) {
	defer func() {
		c.infoMu.Lock()
		c.recheckBusy = false
		c.infoMu.Unlock()
	}()
	info := c.snapshotInfo()
	if port == 0 {
		port = info.Port
	}
	c.infoMu.RLock()
	lowID := c.hasLowID
	c.infoMu.RUnlock()
	reachable := false
	switch {
	case !lowID && port == info.Port:
		reachable = true // nothing to test
	case HasHighID(info.IPv4):
		reachable = !c.server.isFirewalledAt(c, port)
	}
	logging.Debugf("tcp firewall recheck remote=%s lowID=%t port=%d->%d reachable=%t",
		c.remoteHost(), lowID, info.Port, port, reachable)
	if !lowID && !reachable {
		port = info.Port
	}
	c.promoteSession(port, lowID && reachable)
}

// promoteSession moves the session to port and, with promote, from its LowID to its
// HighID, then sends OP_IDCHANGE with the resulting ID.
//
// storeMu is held across the state transition and remote DB updates (without
// holding writeMu, so status ticks, NAT callbacks, and ParkSessions never stall
// behind WAN DB latency). writeMu is taken briefly afterwards solely to check
// handover state and write OP_IDCHANGE.
func (c *tcpClient) promoteSession(port uint16, promote bool) {
	if c.handedOff.Load() || c.server.parking.Load() != nil {
		return
	}
	c.storeMu.Lock()
	if c.released || c.handedOff.Load() || c.server.parking.Load() != nil {
		c.storeMu.Unlock()
		return
	}
	c.infoMu.Lock()
	old := c.info
	c.info.Port = port
	promoted := promote && c.hasLowID
	if promoted {
		c.server.LowIDs.Remove(old.ID)
		c.hasLowID = false
		c.info.LowID = false
		c.info.ID = c.info.IPv4
	}
	// Moving ports invalidates any prior IPv6 reachability verdict for the old port
	// when IPv6 probing is enabled, so an unprobed [v6]:newPort is never published.
	v6Invalidated := false
	if port != old.Port && len(c.info.IPv6) == 16 && c.server.tcp().ProbeIPv6 {
		if c.info.IPv6Reachable || c.v6Probed || c.v6Probing {
			v6Invalidated = c.info.IPv6Reachable
			c.info.IPv6Reachable = false
			c.v6Probed = false
			c.v6Probing = false
			c.v6ProbeGen++
		}
	}
	c.idNoticePending = true
	info := c.info
	c.infoMu.Unlock()
	if info.ID != old.ID || info.Port != old.Port {
		if err := c.server.Storage.UpdateClient(old.ID, old.Port, info); err != nil {
			logging.Warnf("storage update client remote=%s storeID=%d failed: %v", c.remoteHost(), info.StoreID, err)
		}
	}
	if v6Invalidated {
		if err := c.server.Storage.UpdateClientIPv6(info); err != nil {
			logging.Warnf("storage update client ipv6 remote=%s storeID=%d failed: %v", c.remoteHost(), info.StoreID, err)
		}
	}
	c.storeMu.Unlock()
	if promoted {
		c.server.natCallback.forgetLowID(old.ID)
		logging.Infof("firewall recheck promoted remote=%s lowID=%d -> highID=%d port=%d",
			c.remoteHost(), old.ID, info.ID, info.Port)
	} else if info.Port != old.Port {
		logging.Infof("firewall recheck moved port remote=%s id=%d lowID=%t port=%d->%d",
			c.remoteHost(), info.ID, info.LowID, old.Port, info.Port)
	}
	c.sendIDChangeNotice()
}

// sendIDChangeNotice writes OP_IDCHANGE with the session's current ID and clears
// idNoticePending. Holding writeMu is what matters: until ParkSessions holds it
// the socket and keystream are still this process's, even with parking set. Once
// the session is handed off the pending flag went with its state, and the
// successor sends the notice instead.
func (c *tcpClient) sendIDChangeNotice() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.handedOff.Load() {
		return
	}
	c.infoMu.Lock()
	pending := c.idNoticePending
	c.idNoticePending = false
	id := c.info.ID
	c.infoMu.Unlock()
	if !pending {
		return
	}
	if packet := c.buildIDChange(id); packet != nil {
		_ = c.writeRawLocked(packet.Bytes())
	}
}

// sendIdentNotice is sendIDChangeNotice for the OP_SERVERIDENT that carries an
// IPv6 dial-back verdict.
func (c *tcpClient) sendIdentNotice() {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.handedOff.Load() {
		return
	}
	c.infoMu.Lock()
	pending := c.identNoticePending
	c.identNoticePending = false
	c.infoMu.Unlock()
	if !pending {
		return
	}
	_ = c.writePacketLocked(c.buildServerIdent(nil))
}

// sendPendingNotices sends what a predecessor changed but could not announce
// before the handover froze the session.
func (c *tcpClient) sendPendingNotices() {
	c.sendIDChangeNotice()
	c.sendIdentNotice()
}
