package ed2k

import (
	"bytes"
	"testing"

	"enode/storage"
)

// guardedMemoryEngine is a memory engine whose guard reports what the test says.
type guardedMemoryEngine struct {
	*storage.MemoryEngine
	available bool
	connects  int
}

func (e *guardedMemoryEngine) GuardStatus() storage.GuardStatus {
	return storage.GuardStatus{Name: "test", Available: e.available}
}

func (e *guardedMemoryEngine) Connect(info storage.ClientInfo) (uint64, error) {
	e.connects++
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
