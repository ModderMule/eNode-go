package ed2k

import (
	"bytes"
	"net"
	"time"

	"enode/logging"
)

// maxIPv6Dials caps the IPv6 dial-backs a session may run in a burst, the login's
// included. Each goes where the client points it, so without a cap a client could aim
// the server at any number of addresses. Same cap as ed2k-server (README, IPv6).
const maxIPv6Dials = 4

// ipv6DialRefill gives one spent dial back, up to maxIPv6Dials, so a long session can
// still re-test after its prefix rotates or its pinhole closes and opens again (aMule
// withdraws and resends its address then: two dials a lost pinhole). The burst stays
// at maxIPv6Dials, so a client naming address after address gets at most 48 more
// dials a day, each to its login port. As ed2k-server 0.9.91
// (andrey23127/ed2k-server#67); eNode-go issue #3.
const ipv6DialRefill = 30 * time.Minute

// handleIPv6Update answers OpIPv6Update (0x63): <ipv6 16>, the client's new public
// IPv6, or zeros to withdraw it. No reply. Rules, after ed2k-server (README, IPv6;
// issues #34, #43, #60):
//
//   - A session that arrived over IPv6 keeps its observed address; the update is
//     ignored.
//   - Zeros withdraw the address and the client's IPv6 capability. Any other
//     address makes the client able to receive IPv6 sources; only a public one is
//     published.
//   - A new public address is dialled back before it is published (probing on), or
//     published on trust (probing off). The verdict comes in a fresh OP_SERVERIDENT.
//   - The same address again starts nothing while its dial-back runs or after one
//     passed. After one failed, it is dialled again (a router may have opened a
//     pinhole since). Never more than maxIPv6Dials dials in a burst; one comes back
//     every ipv6DialRefill (takeV6DialLocked).
//   - An address held because no dial was left is dialled once one comes back: on a
//     repeat, or by the status loop (redialHeldIPv6), since aMule repeats an address
//     only when its pinhole opens.
func (c *tcpClient) handleIPv6Update(data *Buffer) {
	if !c.server.publishV6Sources() {
		logging.Debugf("tcp ipv6 update ignored remote=%s: ipv6.publishSources off", c.remoteHost())
		return
	}
	if data.Remaining() != 16 {
		logging.Debugf("tcp ipv6 update ignored remote=%s: payload %d bytes", c.remoteHost(), data.Remaining())
		return
	}
	addr := append([]byte(nil), data.Bytes()[data.Pos():data.Pos()+16]...)
	if c.connectedV6 {
		logging.Debugf("tcp ipv6 update ignored remote=%s: session is ipv6, keeps %s", c.remoteHost(), c.peerIP)
		return
	}
	withdraw := bytes.Equal(addr, make([]byte, 16))
	public := !withdraw && IsPublicIPv6(net.IP(addr))
	if !public {
		addr = nil
	}
	probe := c.server.tcp().ProbeIPv6

	c.storeMu.Lock()
	if c.released {
		c.storeMu.Unlock()
		return
	}
	c.infoMu.Lock()
	c.ipv6Capable = !withdraw
	if withdraw {
		// No IPv6 to dial a requester from: the opt-in goes with it, as in
		// ed2k-server. The client opts in again after announcing a new address.
		c.v6CallbackOptIn = false
	}
	same := bytes.Equal(addr, c.info.IPv6)
	var dial, changed, capped bool
	switch {
	case same && addr == nil:
		// Nothing published before or after.
	case same:
		// A repeat: only a failed dial-back is worth another.
		if probe && !c.v6Probing && !(c.v6Probed && c.info.IPv6Reachable) {
			dial = c.takeV6DialLocked()
			capped = !dial
		}
	default:
		changed = true
		c.info.IPv6 = addr
		c.info.IPv6Reachable = addr != nil && !probe
		c.v6Probing, c.v6Probed = false, false
		c.v6ProbeGen++
		if addr != nil && probe {
			dial = c.takeV6DialLocked()
			capped = !dial
		}
	}
	var probeGen uint32
	if dial {
		c.v6Probing = true
		c.v6ProbeGen++
		probeGen = c.v6ProbeGen
	}
	info := c.info
	c.infoMu.Unlock()
	if changed {
		if err := c.server.Storage.UpdateClientIPv6(info); err != nil {
			logging.Warnf("storage update client ipv6 remote=%s storeID=%d failed: %v", c.remoteHost(), info.StoreID, err)
		}
	}
	c.storeMu.Unlock()

	logging.Infof("tcp ipv6 update remote=%s ipv6=%s withdraw=%t public=%t changed=%t dial=%t capped=%t",
		c.remoteHost(), net.IP(addr), withdraw, public, changed, dial, capped)
	switch {
	case dial:
		go c.runIPv6Probe(addr, probeGen)
	case changed && addr != nil && !probe:
		// Published on trust: the verdict (0x03) is known now.
		c.sendServerIdent(nil)
	}
}

// runIPv6Probe dials addr back and applies the verdict, unless a newer update or
// probe generation superseded this one or the session is gone.
func (c *tcpClient) runIPv6Probe(addr []byte, gen uint32) {
	reachable, dialed := c.server.isIPv6ReachableAt(c, addr)

	// Hold storeMu only across the DB update so writeMu is never blocked behind
	// remote DB latency; acquire writeMu briefly afterwards for the wire write.
	c.storeMu.Lock()
	c.infoMu.Lock()
	if !c.v6Probing || c.v6ProbeGen != gen || !bytes.Equal(c.info.IPv6, addr) {
		c.infoMu.Unlock()
		c.storeMu.Unlock()
		return
	}
	c.v6Probing = false
	if c.released || c.handedOff.Load() || c.server.parking.Load() != nil {
		c.infoMu.Unlock()
		c.storeMu.Unlock()
		return
	}
	if !dialed {
		// Shed over tcp.maxDialBacks: nothing was learned, so the verdict stays as
		// it was (a new address is held, unpublished), the dial is given back, and
		// redialHeldIPv6 tries a held address again on a later status visit.
		if c.v6Dials > 0 {
			c.v6Dials--
		}
		reachable = c.info.IPv6Reachable
	} else {
		c.v6Probed = true
	}
	changed := c.info.IPv6Reachable != reachable
	c.info.IPv6Reachable = reachable
	c.identNoticePending = true
	info := c.info
	c.infoMu.Unlock()
	if changed {
		if err := c.server.Storage.UpdateClientIPv6(info); err != nil {
			logging.Warnf("storage update client ipv6 remote=%s storeID=%d failed: %v", c.remoteHost(), info.StoreID, err)
		}
	}
	c.storeMu.Unlock()
	logging.Infof("tcp ipv6 update verdict remote=%s ipv6=%s reachable=%t", c.remoteHost(), net.IP(info.IPv6), reachable)
	c.sendIdentNotice()
}

// redialHeldIPv6 is the status loop's visit: it refills the session's dials and, if
// its address is held for want of one (or because a handover dropped a dial-back in
// flight), dials it now. ed2k-server sweeps for this each minute; the status loop
// visits each session once per tcp.serverStatusInterval (5 min by default).
func (c *tcpClient) redialHeldIPv6() {
	if c.connectedV6 || !c.server.publishV6Sources() || !c.server.tcp().ProbeIPv6 {
		return
	}
	c.infoMu.Lock()
	var addr []byte
	var probeGen uint32
	held := len(c.info.IPv6) == 16 && !c.v6Probing && !c.v6Probed && !c.info.IPv6Reachable
	if held && c.takeV6DialLocked() {
		c.v6Probing = true
		c.v6ProbeGen++
		probeGen = c.v6ProbeGen
		addr = c.info.IPv6
	} else {
		// Keeps the 16-bit clock within reach of now.
		c.refillV6DialsLocked()
	}
	c.infoMu.Unlock()
	if addr == nil {
		return
	}
	logging.Infof("tcp ipv6 held address redial remote=%s ipv6=%s", c.remoteHost(), net.IP(addr))
	// runIPv6Probe drops the verdict of a session released or handed off meanwhile.
	go c.runIPv6Probe(addr, probeGen)
}

// ipv6StatusLocked is the TagIPv6Status bitfield for the session's IPv6: 0 without
// one, 0x01 (held) while its dial-back runs or when none could run, then 0x07 or 0x05
// after a dial-back, 0x03 when published on trust. The caller holds infoMu.
func (c *tcpClient) ipv6StatusLocked() uint8 {
	if len(c.info.IPv6) != 16 {
		return 0
	}
	status := IPv6StatusHave
	if c.v6Probing {
		return status
	}
	if c.info.IPv6Reachable {
		status |= IPv6StatusReachable
	}
	if c.v6Probed {
		status |= IPv6StatusProbed
	}
	return status
}

// v6DialClock is the dial refill clock: whole minutes since connectedAt plus one, in
// 16 bits, so zero means unset (a state handed over from a build before the refill).
// It wraps after ~45 days; the status loop refills every session far more often, so
// two readings that are compared are never that far apart.
func (c *tcpClient) v6DialClock() uint16 {
	v := uint16(time.Since(c.connectedAt)/time.Minute) + 1
	if v == 0 {
		return 1
	}
	return v
}

// takeV6DialLocked refills, then spends one dial if any is left. The caller holds
// infoMu.
func (c *tcpClient) takeV6DialLocked() bool {
	c.refillV6DialsLocked()
	if c.v6Dials >= maxIPv6Dials {
		return false
	}
	c.v6Dials++
	return true
}

// refillV6DialsLocked gives back one spent dial per ipv6DialRefill since v6RefillAt.
// The clock runs only while a dial is spent, and keeps the remainder of a period, so
// a burst comes back one dial every ipv6DialRefill. The caller holds infoMu.
func (c *tcpClient) refillV6DialsLocked() {
	now := c.v6DialClock()
	if c.v6Dials == 0 {
		c.v6RefillAt = now
		return
	}
	period := uint16(ipv6DialRefill / time.Minute)
	n := (now - c.v6RefillAt) / period
	if n == 0 {
		return
	}
	if n >= uint16(c.v6Dials) {
		c.v6Dials = 0
		c.v6RefillAt = now
		return
	}
	c.v6Dials -= uint8(n)
	c.v6RefillAt += n * period
}
