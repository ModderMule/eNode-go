package ed2k

import (
	"bytes"
	"sync/atomic"
	"testing"

	"enode/storage"
)

// guardedMemoryEngine is a memory engine whose guard reports what the test says.
type guardedMemoryEngine struct {
	*storage.MemoryEngine
	available bool
	connects  int
	// connectErr, when set, is what Connect answers, as a guard would when busy.
	connectErr error
}

func (e *guardedMemoryEngine) GuardStatus() storage.GuardStatus {
	return storage.GuardStatus{Name: "test", Available: e.available}
}

func (e *guardedMemoryEngine) Connect(info storage.ClientInfo) (uint64, error) {
	e.connects++
	if e.connectErr != nil {
		return 0, e.connectErr
	}
	return e.MemoryEngine.Connect(info)
}

func TestLoginRefusedWhileStorageUnavailable(t *testing.T) {
	engine := &guardedMemoryEngine{MemoryEngine: storage.NewMemoryEngine()}
	rt := NewServerRuntime(TCPRuntimeConfig{Address: "127.0.0.1", Port: 4661, AllowLowIDs: true},
		UDPRuntimeConfig{}, engine)
	probes := 0
	rt.firewallProbe = func(*tcpClient) bool { probes++; return true }

	conn := &recordingConn{}
	client := newTCPClient(rt, conn, false)
	client.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x61}, 16), 0, 4662))
	msgs := serverMessages(t, conn)
	t.Logf("input: login with the database circuit open; output: logged=%t closed=%d probes=%d connects=%d refused=%d messages=%q",
		client.isLogged(), conn.closed, probes, engine.connects, rt.BlockStats().StorageLogins, msgs)
	if client.isLogged() || conn.closed == 0 {
		t.Fatalf("logged=%t closed=%d: the login must be refused", client.isLogged(), conn.closed)
	}
	if probes != 0 || engine.connects != 0 {
		t.Fatalf("probes=%d connects=%d: a refused login must not dial back or touch storage", probes, engine.connects)
	}
	if len(msgs) != 1 || msgs[0] != msgStorageUnavailable {
		t.Fatalf("messages = %q, want exactly %q", msgs, msgStorageUnavailable)
	}
	if rt.BlockStats().StorageLogins != 1 {
		t.Fatalf("StorageLogins = %d, want 1", rt.BlockStats().StorageLogins)
	}

	engine.available = true
	other := newTCPClient(rt, &recordingConn{}, false)
	other.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x62}, 16), 0, 4662))
	t.Logf("input: login once the database answers again; output: logged=%t connects=%d", other.isLogged(), engine.connects)
	if !other.isLogged() {
		t.Fatal("once the database answers, logins must be accepted again")
	}
}

// TestLoginRefusedWhileStorageBusy: a Connect the guard refused as busy (no slot
// within storage.guard.slotWaitMs) tells the client to come back, is counted, and
// leaves no session behind.
func TestLoginRefusedWhileStorageBusy(t *testing.T) {
	engine := &guardedMemoryEngine{MemoryEngine: storage.NewMemoryEngine(), available: true,
		connectErr: storage.ErrStorageBusy}
	rt := NewServerRuntime(TCPRuntimeConfig{Address: "127.0.0.1", Port: 4661, AllowLowIDs: true},
		UDPRuntimeConfig{}, engine)
	rt.firewallProbe = func(*tcpClient) bool { return true }

	conn := &recordingConn{}
	client := newTCPClient(rt, conn, false)
	client.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x63}, 16), 0, 4662))
	msgs := serverMessages(t, conn)
	st := rt.BlockStats()
	t.Logf("input: login while Connect answers busy; output: logged=%t closed=%d connects=%d busy=%d unavailable=%d messages=%q",
		client.isLogged(), conn.closed, engine.connects, st.StorageBusyLogins, st.StorageLogins, msgs)
	if client.isLogged() || conn.closed == 0 {
		t.Fatalf("logged=%t closed=%d: the login must be refused", client.isLogged(), conn.closed)
	}
	if engine.connects != 1 {
		t.Fatalf("connects=%d: a busy login must ask the database once and no more", engine.connects)
	}
	if len(msgs) != 1 || msgs[0] != msgStorageBusy {
		t.Fatalf("messages = %q, want exactly %q", msgs, msgStorageBusy)
	}
	if st.StorageBusyLogins != 1 || st.StorageLogins != 0 {
		t.Fatalf("busy=%d unavailable=%d, want 1 and 0", st.StorageBusyLogins, st.StorageLogins)
	}
}

// TestDialBackCapGivesLowID: with tcp.maxDialBacks dial-backs in flight, the next
// login is not dialed: it gets a LowID at once and is counted as shed. Once the
// slot is free, logins are dialed again.
func TestDialBackCapGivesLowID(t *testing.T) {
	rt := NewServerRuntime(TCPRuntimeConfig{Address: "127.0.0.1", Port: 4661, AllowLowIDs: true, MaxDialBacks: 1},
		UDPRuntimeConfig{}, storage.NewMemoryEngine())
	var probes atomic.Int32
	entered, hold := make(chan struct{}), make(chan struct{})
	rt.firewallProbe = func(*tcpClient) bool {
		if probes.Add(1) == 1 {
			close(entered)
			<-hold
		}
		return false // reachable: HighID
	}

	first := newTCPClient(rt, &recordingConn{}, false)
	done := make(chan struct{})
	go func() {
		first.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x64}, 16), 0, 4662))
		close(done)
	}()
	<-entered

	second := newTCPClient(rt, &recordingConn{}, false)
	second.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x65}, 16), 0, 4662))
	info := second.snapshotInfo()
	t.Logf("input: login while the only dial-back slot is taken; output: logged=%t lowID=%t probes=%d shed=%d",
		second.isLogged(), info.LowID, probes.Load(), rt.BlockStats().DialBackShed)
	if !second.isLogged() || !info.LowID || probes.Load() != 1 || rt.BlockStats().DialBackShed != 1 {
		t.Fatalf("want a logged-in LowID without a dial-back, counted once as shed")
	}

	close(hold)
	<-done
	third := newTCPClient(rt, &recordingConn{}, false)
	third.handlePacket(loginPacket(t, bytes.Repeat([]byte{0x66}, 16), 0, 4662))
	t.Logf("input: logins after the slot is free; output: first lowID=%t third lowID=%t probes=%d inFlight=%d",
		first.snapshotInfo().LowID, third.snapshotInfo().LowID, probes.Load(), rt.dialBacks.Load())
	if first.snapshotInfo().LowID || third.snapshotInfo().LowID || probes.Load() != 2 || rt.dialBacks.Load() != 0 {
		t.Fatalf("dialed logins must get their HighID and free their slot")
	}
}
