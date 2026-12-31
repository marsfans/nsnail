package main

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

// TestQuicKeyDerivation 用 RFC 9001 Appendix A.1 的官方测试向量校验 HKDF 密钥派生。
func TestQuicKeyDerivation(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	k := deriveQuicKeys(dcid)
	wantKey, _ := hex.DecodeString("1f369613dd76d5467730efcbe3b1a22d")
	wantIV, _ := hex.DecodeString("fa044b2f42a3fd3b46fb255c")
	wantHP, _ := hex.DecodeString("9f50449e04a0e810283a1e9933adedd2")
	if !bytes.Equal(k.key, wantKey) {
		t.Errorf("key 不匹配: got %x want %x", k.key, wantKey)
	}
	if !bytes.Equal(k.iv, wantIV) {
		t.Errorf("iv 不匹配: got %x want %x", k.iv, wantIV)
	}
	if !bytes.Equal(k.hp, wantHP) {
		t.Errorf("hp 不匹配: got %x want %x", k.hp, wantHP)
	}
}

// TestBuildQUICInitial 校验 Initial 包长度与固定头字段符合 RFC 9000。
func TestBuildQUICInitial(t *testing.T) {
	pkt, err := buildQUICInitial("example.com", "example.com")
	if err != nil {
		t.Fatalf("构造失败: %v", err)
	}
	if len(pkt) != 1200 {
		t.Errorf("Initial datagram 应为 1200 字节, got %d", len(pkt))
	}
	if pkt[0]&0xc0 != 0xc0 {
		t.Errorf("首字节高两位应为 long header + fixed bit, got 0x%02x", pkt[0])
	}
	if v := pkt[1:5]; !bytes.Equal(v, []byte{0, 0, 0, 1}) {
		t.Errorf("版本应为 0x00000001, got %x", v)
	}
}

func TestHexToIP(t *testing.T) {
	cases := map[string]string{
		"0100000A": "10.0.0.1",
		"00000000": "0.0.0.0",
		"00000001": "1.0.0.0",
		"FFFFFF0A": "10.255.255.255",
	}
	for in, want := range cases {
		got := hexToIP(in)
		if got == nil || got.String() != want {
			t.Errorf("hexToIP(%s) = %v, want %s", in, got, want)
		}
	}
	if hexToIP("zz") != nil {
		t.Error("非法输入应返回 nil")
	}
}

func TestMatchRouteLongestPrefix(t *testing.T) {
	_, cidr8, _ := net.ParseCIDR("10.0.0.0/8")
	_, cidr16, _ := net.ParseCIDR("10.1.0.0/16")
	_, def, _ := net.ParseCIDR("0.0.0.0/0")
	entries := []routeEntry{
		{Dest: def.IP.To4(), Mask: def.Mask, Gateway: net.ParseIP("192.168.1.1").To4(), Iface: "eth0", Metric: 100},
		{Dest: cidr8.IP.To4(), Mask: cidr8.Mask, Gateway: net.ParseIP("192.168.1.2").To4(), Iface: "eth1", Metric: 10},
		{Dest: cidr16.IP.To4(), Mask: cidr16.Mask, Gateway: net.ParseIP("192.168.1.3").To4(), Iface: "eth2", Metric: 20},
	}
	if r := matchRoute(entries, net.ParseIP("10.1.2.3")); r == nil || r.Iface != "eth2" {
		t.Errorf("10.1.2.3 应匹配 /16 路由 eth2, got %+v", r)
	}
	if r := matchRoute(entries, net.ParseIP("10.2.2.3")); r == nil || r.Iface != "eth1" {
		t.Errorf("10.2.2.3 应匹配 /8 路由 eth1, got %+v", r)
	}
	if r := matchRoute(entries, net.ParseIP("8.8.8.8")); r == nil || r.Iface != "eth0" {
		t.Errorf("8.8.8.8 应匹配默认路由 eth0, got %+v", r)
	}
}

func TestVcardName(t *testing.T) {
	e := rdapEntity{
		Handle: "H1",
		VCardArray: []any{
			"vcard",
			[]any{
				[]any{"version", map[string]any{}, "text", "4.0"},
				[]any{"fn", map[string]any{}, "text", "Example Registrar Inc."},
			},
		},
	}
	if got := vcardName(e); got != "Example Registrar Inc." {
		t.Errorf("vcardName = %q", got)
	}
	if got := vcardName(rdapEntity{Handle: "H2"}); got != "H2" {
		t.Errorf("无 vcard 时应回退 handle, got %q", got)
	}
}

func TestEchoIDSeq(t *testing.T) {
	// 20 字节 IP 头 + 8 字节 ICMP Echo 头（type/code/checksum/id/seq）
	raw := make([]byte, 28)
	raw[0] = 0x45 // IHL=5
	raw[20] = 8   // Echo
	raw[24] = 0x12
	raw[25] = 0x34
	raw[26] = 0x00
	raw[27] = 0x07
	id, seq := echoIDSeq(raw)
	if id != 0x1234 || seq != 7 {
		t.Errorf("echoIDSeq = (%#x, %d), want (0x1234, 7)", id, seq)
	}
	if id, seq := echoIDSeq(raw[:10]); id != -1 || seq != -1 {
		t.Error("过短报文应返回 (-1,-1)")
	}
}
