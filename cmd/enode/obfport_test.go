package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"enode/config"
	"enode/ed2k"
)

// OP_GLOBSERVSTATRES names an obfuscated port only when a socket listens on it: some
// clients take any nonzero port as an offer, whatever the flags say (issue #9). The
// gossip socket is bound without supportCrypt too.
func TestStatResObfuscatedPortsFollowListeners(t *testing.T) {
	cases := []struct {
		name, yaml       string
		tcpPort, udpPort uint16
		flag             bool
	}{
		{"crypt off", "supportCrypt: false\ntcp:\n  portObfuscated: 5565\n", 0, 5569, false},
		{"crypt off, port 0 defaulted", "supportCrypt: false\ntcp:\n  portObfuscated: 0\n", 0, 5569, false},
		{"crypt and gossip off", "supportCrypt: false\ngossip:\n  enabled: false\n", 0, 0, false},
		{"crypt on", "supportCrypt: true\n", 5565, 5569, true},
		{"crypt on, gossip off", "supportCrypt: true\ngossip:\n  enabled: false\n", 5565, 5567, true},
	}
	for _, tc := range cases {
		path := filepath.Join(t.TempDir(), "enode.yaml")
		if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		_, udp := buildRuntimeConfigs(cfg, bootDerived{})
		packet, err := ed2k.BuildGlobServStatResPacket(1, ed2k.UDPConfig{
			UDPFlags: udp.UDPFlags, UDPPortObf: udp.UDPPortObf, TCPPortObf: udp.TCPPortObf,
		}, 0, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		payload := packet.Bytes()[2:]
		flag := binary.LittleEndian.Uint32(payload[24:])&ed2k.FlagTcpObfusc != 0
		udpPort := binary.LittleEndian.Uint16(payload[32:])
		tcpPort := binary.LittleEndian.Uint16(payload[34:])
		t.Logf("input: %s, output: tcp obfuscation flag=%t tcp=%d udp=%d", tc.name, flag, tcpPort, udpPort)
		if flag != tc.flag || tcpPort != tc.tcpPort || udpPort != tc.udpPort {
			t.Errorf("%s: flag=%t tcp=%d udp=%d, want %t %d %d", tc.name, flag, tcpPort, udpPort, tc.flag, tc.tcpPort, tc.udpPort)
		}
	}
}
