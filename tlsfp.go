package main

// TLS 能力矩阵（指纹式探测）：逐项测试目标支持的 TLS 版本、密码套件、ALPN 协议，
// 并给出证书 SHA-256 指纹、公钥/签名算法与 OCSP 装订状态。
// 类似 sslyze / nmap ssl-enum-ciphers 的核心能力，全部用标准库 crypto/tls 实现。

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

type tlsfpConfig struct {
	enabled bool
	port    int
	timeout time.Duration
}

var tlscfg tlsfpConfig

// tryTLSHandshake 用指定版本/套件/ALPN 尝试一次握手。
func tryTLSHandshake(host string, port int, minVer, maxVer uint16, suites []uint16, alpn []string, timeout time.Duration) (*tls.ConnectionState, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         minVer,
		MaxVersion:         maxVer,
		CipherSuites:       suites,
		NextProtos:         alpn,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.ConnectionState()
	return &st, nil
}

// tlsFingerprint 探测目标 TLS 能力矩阵，返回多行文本。
func tlsFingerprint(host string) string {
	addr := net.JoinHostPort(host, strconv.Itoa(tlscfg.port))
	var b strings.Builder
	fmt.Fprintf(&b, "  TLS 能力矩阵:\t%s", addr)

	// 1. 版本支持
	type verCase struct {
		name string
		ver  uint16
	}
	versions := []verCase{
		{"TLS1.0", tls.VersionTLS10},
		{"TLS1.1", tls.VersionTLS11},
		{"TLS1.2", tls.VersionTLS12},
		{"TLS1.3", tls.VersionTLS13},
	}
	var verParts []string
	var anyState *tls.ConnectionState
	for _, vc := range versions {
		var suites []uint16
		if vc.ver <= tls.VersionTLS11 {
			// Go 1.22+ 默认禁用旧套件，显式列出可用的 ECDHE CBC 套件
			suites = []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
			}
		}
		st, err := tryTLSHandshake(host, tlscfg.port, vc.ver, vc.ver, suites, []string{"h2", "http/1.1"}, tlscfg.timeout)
		if err != nil {
			verParts = append(verParts, vc.name+" ✗")
		} else {
			verParts = append(verParts, vc.name+" ✓")
			if anyState == nil {
				anyState = st
			}
		}
	}
	fmt.Fprintf(&b, "\n    版本支持:   %s", strings.Join(verParts, "  "))
	if anyState == nil {
		fmt.Fprintf(&b, "\n    结论:       无法完成任何 TLS 握手（端口未开放或非 TLS 服务）")
		return b.String()
	}

	// 2. ALPN 协商
	alpn := "未协商"
	if anyState.NegotiatedProtocol != "" {
		alpn = anyState.NegotiatedProtocol
	}
	fmt.Fprintf(&b, "\n    ALPN:       %s", alpn)

	// 3. 证书指纹与算法
	if len(anyState.PeerCertificates) > 0 {
		cert := anyState.PeerCertificates[0]
		sum := sha256.Sum256(cert.Raw)
		fmt.Fprintf(&b, "\n    证书指纹:   SHA256:%X", sum)
		fmt.Fprintf(&b, "\n    公钥/签名:  %s / %s", cert.PublicKeyAlgorithm, cert.SignatureAlgorithm)
		fmt.Fprintf(&b, "\n    证书链:     %d 级", len(anyState.PeerCertificates))
	}
	if len(anyState.OCSPResponse) > 0 {
		fmt.Fprintf(&b, "\n    OCSP 装订:  支持 (%d 字节)", len(anyState.OCSPResponse))
	} else {
		fmt.Fprintf(&b, "\n    OCSP 装订:  未提供")
	}

	// 4. TLS 1.2 套件枚举
	tls12Suites := []uint16{
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
		tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	}
	var supported, unsupported []string
	for _, s := range tls12Suites {
		_, err := tryTLSHandshake(host, tlscfg.port, tls.VersionTLS12, tls.VersionTLS12, []uint16{s}, nil, tlscfg.timeout)
		name := tls.CipherSuiteName(s)
		if err == nil {
			supported = append(supported, name)
		} else {
			unsupported = append(unsupported, name)
		}
	}
	fmt.Fprintf(&b, "\n    TLS1.2 套件: 支持 %d / 测试 %d", len(supported), len(tls12Suites))
	for _, s := range supported {
		fmt.Fprintf(&b, "\n      ✓ %s", s)
	}
	for _, s := range unsupported {
		fmt.Fprintf(&b, "\n      ✗ %s", s)
	}

	// 5. TLS 1.3 协商套件（Go 不允许禁用单个 TLS1.3 套件，只能报告实际协商结果）
	if st13, err := tryTLSHandshake(host, tlscfg.port, tls.VersionTLS13, tls.VersionTLS13, nil, []string{"h2", "http/1.1"}, tlscfg.timeout); err == nil {
		fmt.Fprintf(&b, "\n    TLS1.3 协商: %s", tls.CipherSuiteName(st13.CipherSuite))
	} else {
		fmt.Fprintf(&b, "\n    TLS1.3 协商: 未启用")
	}
	return b.String()
}
