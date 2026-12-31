package main

// UDP 与 QUIC 探测：补齐 ICMP / TCP 之外的协议盲区。
// -udp：面向 DNS(53) / NTP(123) / 自定义载荷的 UDP 往返探测，统计丢包与延迟；
//       对 connected UDP socket，Linux/部分系统收到 ICMP Port Unreachable 会返回 ECONNREFUSED，
//       可据此判定端口关闭；其余超时只能说明"无响应"（丢包或被防火墙静默丢弃）。
// -quic：按 RFC 9000/9001 构造真实的 QUIC v1 Initial 包（含 HKDF 密钥派生、
//       TLS 1.3 ClientHello、X25519 key_share、AES-128-GCM 加密与首部保护），
//       向 UDP/443 发送并等待服务端响应，以此判断 QUIC/HTTP3 是否可用。纯标准库实现。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type udpConfig struct {
	enabled bool
	port    int
	count   int
	timeout time.Duration
	payload string // 自定义十六进制载荷；为空时按端口自动选择
}

var ucfg udpConfig

type quicConfig struct {
	enabled bool
	port    int
	timeout time.Duration
}

var qcfg quicConfig

// udpProbe 对 host:port 发起 UDP 往返探测，返回多行文本结果。
func udpProbe(host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		ips := resolveA(host)
		if len(ips) == 0 {
			return fmt.Sprintf("  UDP:\t无法解析域名 %s 的 A 记录", host)
		}
		ip = net.ParseIP(ips[0])
	}
	port := ucfg.port
	var b strings.Builder
	fmt.Fprintf(&b, "  UDP to %s:%d (count=%d):", ip, port, ucfg.count)

	var custom []byte
	if ucfg.payload != "" {
		var err error
		custom, err = hex.DecodeString(strings.ReplaceAll(ucfg.payload, " ", ""))
		if err != nil {
			return b.String() + fmt.Sprintf("\n    -udp-payload 不是合法十六进制: %v", err)
		}
	}

	var rtts []float64
	closed := 0
	for i := 0; i < ucfg.count; i++ {
		conn, err := net.DialUDP("udp4", localUDPAddr(ip), &net.UDPAddr{IP: ip.To4(), Port: port})
		if err != nil {
			fmt.Fprintf(&b, "\n    %d: 拨号失败 (%v)", i+1, err)
			continue
		}
		req, kind := udpRequest(port, custom, host)
		start := time.Now()
		_, err = conn.Write(req)
		if err != nil {
			fmt.Fprintf(&b, "\n    %d: 发送失败 (%v)", i+1, err)
			conn.Close()
			continue
		}
		_ = conn.SetReadDeadline(start.Add(ucfg.timeout))
		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			// connected UDP 在收到 ICMP Port Unreachable 时通常返回 ECONNREFUSED
			if ne, ok := err.(net.Error); ok && strings.Contains(strings.ToLower(ne.Error()), "refused") {
				closed++
				fmt.Fprintf(&b, "\n    %d: 端口关闭 (ICMP port unreachable)", i+1)
			} else {
				fmt.Fprintf(&b, "\n    %d: 无响应 (%.0fms 超时)", i+1, float64(ucfg.timeout.Milliseconds()))
			}
			continue
		}
		rtt := float64(time.Since(start).Microseconds()) / 1000
		rtts = append(rtts, rtt)
		fmt.Fprintf(&b, "\n    %d: 响应 %d 字节  %.1fms%s", i+1, n, rtt, udpReplyDetail(kind, buf[:n]))
	}

	sent := ucfg.count
	fmt.Fprintf(&b, "\n    sent=%d received=%d loss=%.0f%%", sent, len(rtts), float64(sent-len(rtts))/float64(sent)*100)
	if closed > 0 {
		fmt.Fprintf(&b, " (其中 %d 次明确收到端口不可达)", closed)
	}
	if len(rtts) > 0 {
		min, max, sum := rtts[0], rtts[0], 0.0
		for _, r := range rtts {
			if r < min {
				min = r
			}
			if r > max {
				max = r
			}
			sum += r
		}
		fmt.Fprintf(&b, " min/avg/max = %.1f/%.1f/%.1fms", min, sum/float64(len(rtts)), max)
	}
	fmt.Fprintf(&b, "\n    说明: UDP 无连接，无响应可能是丢包或防火墙静默丢弃，不等于端口关闭")
	return b.String()
}

// udpRequest 根据端口生成合适的 UDP 请求载荷。
func udpRequest(port int, custom []byte, host string) ([]byte, string) {
	if len(custom) > 0 {
		return custom, "custom"
	}
	switch port {
	case 53:
		m := new(dns.Msg)
		m.SetQuestion("example.com.", dns.TypeA)
		m.RecursionDesired = true
		if pkt, err := m.Pack(); err == nil {
			return pkt, "dns"
		}
	case 123:
		// NTPv4 客户端模式 3 请求（48 字节）
		pkt := make([]byte, 48)
		pkt[0] = 0x1b
		return pkt, "ntp"
	case 161:
		// SNMPv2c get-request: public community + sysDescr.0
		pkt := []byte{
			0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
			0xa0, 0x1c, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
			0x30, 0x11, 0x30, 0x0f, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
		}
		return pkt, "snmp"
	}
	return []byte("nsnali-udp-probe"), "echo"
}

// udpReplyDetail 对已知协议的响应做简要解析。
func udpReplyDetail(kind string, data []byte) string {
	switch kind {
	case "dns":
		m := new(dns.Msg)
		if err := m.Unpack(data); err == nil {
			return fmt.Sprintf(" [DNS %s, %d 答案]", dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	case "ntp":
		if len(data) >= 48 {
			mode := data[0] & 0x07
			stratum := data[1]
			sec := binary.BigEndian.Uint32(data[40:44])
			if sec > 0 {
				offset := int64(sec) - 2208988800 - time.Now().Unix()
				return fmt.Sprintf(" [NTP mode=%d stratum=%d 时钟偏移=%ds]", mode, stratum, offset)
			}
			return fmt.Sprintf(" [NTP mode=%d stratum=%d]", mode, stratum)
		}
	}
	return ""
}

// ---------- QUIC v1 Initial 构造（RFC 9000 / 9001） ----------

var quicInitialSalt, _ = hex.DecodeString("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) []byte {
	var out []byte
	var prev []byte
	for i := 1; len(out) < length; i++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{byte(i)})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	prefix := "tls13 " + label
	info := make([]byte, 0, 2+1+len(prefix)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(prefix)))
	info = append(info, prefix...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(secret, info, length)
}

type quicKeys struct {
	key []byte
	iv  []byte
	hp  []byte
}

func deriveQuicKeys(dcid []byte) quicKeys {
	initialSecret := hkdfExtract(quicInitialSalt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	return quicKeys{
		key: hkdfExpandLabel(clientSecret, "quic key", nil, 16),
		iv:  hkdfExpandLabel(clientSecret, "quic iv", nil, 12),
		hp:  hkdfExpandLabel(clientSecret, "quic hp", nil, 16),
	}
}

func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return append(b, byte(v>>8)|0x40, byte(v))
	case v < 1<<30:
		return append(b, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(b, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func appendU16(b []byte, v uint16) []byte {
	return append(b, byte(v>>8), byte(v))
}

func appendExt(b []byte, typ uint16, data []byte) []byte {
	b = appendU16(b, typ)
	b = appendU16(b, uint16(len(data)))
	return append(b, data...)
}

// buildClientHello 构造 TLS 1.3 ClientHello（无记录层，直接供 QUIC CRYPTO 帧使用）。
func buildClientHello(serverName string) ([]byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	pub := priv.PublicKey().Bytes()
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, err
	}

	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version
	body = append(body, random...)
	body = append(body, 0x00) // session_id 长度
	body = appendU16(body, 6) // cipher suites
	body = appendU16(body, 0x1301)
	body = appendU16(body, 0x1302)
	body = appendU16(body, 0x1303)
	body = append(body, 1, 0x00) // compression methods

	var exts []byte
	// SNI
	if serverName != "" {
		host := strings.TrimSuffix(serverName, ".")
		var sni []byte
		sni = append(sni, 0x00)
		sni = appendU16(sni, uint16(len(host)))
		sni = append(sni, host...)
		exts = appendExt(exts, 0x0000, sni)
	}
	// supported_versions
	exts = appendExt(exts, 0x002b, []byte{0x02, 0x03, 0x04})
	// supported_groups (x25519)
	exts = appendExt(exts, 0x000a, []byte{0x00, 0x02, 0x00, 0x1d})
	// key_share (x25519)
	var ks []byte
	ks = appendU16(ks, 0x001d)
	ks = appendU16(ks, uint16(len(pub)))
	ks = append(ks, pub...)
	exts = appendExt(exts, 0x0033, ks)
	// signature_algorithms
	exts = appendExt(exts, 0x000d, []byte{
		0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x08, 0x01,
	})
	// ALPN: h3
	exts = appendExt(exts, 0x0010, []byte{0x00, 0x03, 0x02, 'h', '3'})

	body = appendU16(body, uint16(len(exts)))
	body = append(body, exts...)

	ch := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(ch, body...), nil
}

// buildQUICInitial 返回完整的 QUIC v1 Initial datagram（长度 1200 字节）。
func buildQUICInitial(serverName, host string) ([]byte, error) {
	dcid := make([]byte, 8)
	scid := make([]byte, 8)
	if _, err := rand.Read(dcid); err != nil {
		return nil, err
	}
	if _, err := rand.Read(scid); err != nil {
		return nil, err
	}
	ch, err := buildClientHello(serverName)
	if err != nil {
		return nil, err
	}
	keys := deriveQuicKeys(dcid)

	// 未加保护的 Initial 头（不含 Packet Number）
	header := []byte{0xc0, 0x00, 0x00, 0x00, 0x01, byte(len(dcid))}
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, 0x00) // Token Length = 0

	// CRYPTO frame (type 0x06, offset 0)
	var plain []byte
	plain = append(plain, 0x06, 0x00)
	plain = appendVarint(plain, uint64(len(ch)))
	plain = append(plain, ch...)

	// RFC 9000 要求 Initial datagram 至少 1200 字节，用 PADDING frame 补齐
	plainLen := 1200 - len(header) - 1 - 16 // 1 字节 PN + 16 字节 GCM tag
	if plainLen < len(plain) {
		return nil, fmt.Errorf("ClientHello 过长")
	}
	for len(plain) < plainLen {
		plain = append(plain, 0x00) // PADDING frame
	}

	pn := byte(0x00)
	aad := append(append([]byte{}, header...), pn)
	block, err := aes.NewCipher(keys.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, keys.iv, plain, aad)

	// Header protection：sample 从 PN 字段起始后 4 字节处取 16 字节
	sample := ciphertext[3:19]
	hpBlock, err := aes.NewCipher(keys.hp)
	if err != nil {
		return nil, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], sample)
	first := header[0] ^ (mask[0] & 0x0f)
	pnProtected := pn ^ mask[1]

	pkt := append([]byte{first}, header[1:]...)
	pkt = append(pkt, pnProtected)
	pkt = append(pkt, ciphertext...)
	return pkt, nil
}

// quicProbe 向 host:port 发送 QUIC Initial 包并解析响应类型。
func quicProbe(host string) string {
	ip := net.ParseIP(host)
	sni := host
	if ip == nil {
		ips := resolveA(host)
		if len(ips) == 0 {
			return fmt.Sprintf("  QUIC:\t无法解析域名 %s 的 A 记录", host)
		}
		ip = net.ParseIP(ips[0])
	} else {
		sni = "cloudflare.com" // 纯 IP 探测时给一个通用 SNI
	}
	addr := &net.UDPAddr{IP: ip.To4(), Port: qcfg.port}
	var b strings.Builder
	fmt.Fprintf(&b, "  QUIC to %s (v1, UDP/%d):", ip, qcfg.port)

	pkt, err := buildQUICInitial(sni, host)
	if err != nil {
		return b.String() + fmt.Sprintf("\n    构造 Initial 包失败: %v", err)
	}
	conn, err := net.DialUDP("udp4", localUDPAddr(ip), addr)
	if err != nil {
		return b.String() + fmt.Sprintf("\n    拨号失败: %v", err)
	}
	defer conn.Close()
	start := time.Now()
	if _, err := conn.Write(pkt); err != nil {
		return b.String() + fmt.Sprintf("\n    发送失败: %v", err)
	}
	_ = conn.SetReadDeadline(start.Add(qcfg.timeout))
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	rtt := float64(time.Since(start).Microseconds()) / 1000
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "refused") {
			fmt.Fprintf(&b, "\n    UDP/%d 端口关闭 (ICMP port unreachable)", qcfg.port)
		} else {
			fmt.Fprintf(&b, "\n    无响应 (%.0fms) — UDP/%d 被丢弃或服务端不支持 QUIC", float64(qcfg.timeout.Milliseconds()), qcfg.port)
		}
		return b.String()
	}
	if n == 0 {
		return b.String() + "\n    收到空响应"
	}
	first := buf[0]
	ver := binary.BigEndian.Uint32(buf[1:5])
	if first&0x80 == 0 {
		return b.String() + fmt.Sprintf("\n    收到响应 %d 字节 (%.1fms, 短首部)", n, rtt)
	}
	typ := (first & 0x30) >> 4
	var kind string
	switch {
	case ver == 0:
		kind = "Version Negotiation"
	case typ == 0x03:
		kind = "Retry（服务端要求重试，确认支持 QUIC）"
	case typ == 0x00:
		kind = "Initial（服务端已接受并回应）"
	case typ == 0x02:
		kind = "Handshake"
	default:
		kind = "0-RTT"
	}
	fmt.Fprintf(&b, "\n    ✓ 响应 %d 字节  %.1fms  %s (版本 0x%08x)", n, rtt, kind, ver)
	return b.String()
}
