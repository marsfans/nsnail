package main

// 加密 DNS 与 DNSSEC 验证：
// -doh：DNS over HTTPS（RFC 8484，application/dns-message）
// -dot：DNS over TLS（RFC 7858，853 端口）
// -dnssec：向递归服务器请求 DO 位，检查 AD 标志与 RRSIG 签名，判断解析是否被密码学验证
// 与现有的 -dns-compare 互补，用于区分"CDN 轮询"与"DNS 污染/劫持"。

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type secureDNSConfig struct {
	doh     bool
	dohURL  string
	dot     bool
	dotSrv  string
	dnssec  bool
	qtype   uint16
	timeout time.Duration
}

var sdnscfg secureDNSConfig

// dnsAnswerSummary 提取响应里的 A/AAAA/CNAME 及 DNSSEC 状态。
func dnsAnswerSummary(r *dns.Msg) ([]string, int, string) {
	var ips []string
	rrsigs := 0
	var sigInfo string
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			ips = append(ips, v.A.String())
		case *dns.AAAA:
			ips = append(ips, v.AAAA.String())
		case *dns.CNAME:
			ips = append(ips, "CNAME:"+strings.TrimSuffix(v.Target, "."))
		case *dns.RRSIG:
			rrsigs++
			if sigInfo == "" {
				sigInfo = fmt.Sprintf("RRSIG(%s, 签名者 %s, 到期 %s)",
					dns.AlgorithmToString[v.Algorithm], strings.TrimSuffix(v.SignerName, "."),
					time.Unix(int64(v.Expiration), 0).UTC().Format("2006-01-02"))
			}
		}
	}
	return ips, rrsigs, sigInfo
}

// dohQuery 执行一次 DoH 查询并返回延迟、答案与 DNSSEC 状态。
func dohQuery(domain, endpoint string, qt uint16, timeout time.Duration) (string, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qt)
	m.RecursionDesired = true
	m.SetEdns0(4096, true)
	pkt, err := m.Pack()
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(pkt))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := bwHTTPClient(timeout)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return "", fmt.Errorf("解析 DNS 响应失败: %v", err)
	}
	ips, _, _ := dnsAnswerSummary(r)
	var b strings.Builder
	fmt.Fprintf(&b, "  DoH (%s):\t%.1f ms  %s", endpoint, ms(time.Since(start)), dns.RcodeToString[r.Rcode])
	fmt.Fprintf(&b, "\n    AD=%v  %s", r.AuthenticatedData, strings.Join(ips, ", "))
	if len(ips) == 0 {
		b.WriteString("(无记录)")
	}
	return b.String(), nil
}

// dotQuery 执行一次 DoT 查询。
func dotQuery(domain, server string, qt uint16, timeout time.Duration) (string, error) {
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = server
		server = net.JoinHostPort(server, "853")
	}
	c := &dns.Client{
		Net:     "tcp-tls",
		Timeout: timeout,
		TLSConfig: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
	}
	if boundSrcIP != nil {
		c.Dialer = &net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qt)
	m.RecursionDesired = true
	m.SetEdns0(4096, true)
	start := time.Now()
	r, _, err := c.Exchange(m, server)
	if err != nil {
		return "", err
	}
	ips, _, _ := dnsAnswerSummary(r)
	var b strings.Builder
	fmt.Fprintf(&b, "  DoT (%s):\t%.1f ms  %s", server, ms(time.Since(start)), dns.RcodeToString[r.Rcode])
	fmt.Fprintf(&b, "\n    AD=%v  %s", r.AuthenticatedData, strings.Join(ips, ", "))
	if len(ips) == 0 {
		b.WriteString("(无记录)")
	}
	return b.String(), nil
}

// dnssecProbe 检查 DNSSEC 签名与验证链状态。
func dnssecProbe(domain, server string, qt uint16, timeout time.Duration) string {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	if boundSrcIP != nil {
		c.Dialer = &net.Dialer{Timeout: timeout, LocalAddr: localUDPAddr(nil)}
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qt)
	m.RecursionDesired = true
	m.SetEdns0(4096, true) // DO 位：请求 DNSSEC 记录

	r, _, err := c.Exchange(m, server)
	if err != nil {
		return fmt.Sprintf("  DNSSEC:\t查询 %s 失败: %v", server, err)
	}
	ips, sigs, sigInfo := dnsAnswerSummary(r)
	do := false
	if opt := r.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  DNSSEC (%s):\t%s  AD=%v  DO=%v  RRSIG=%d", server, dns.RcodeToString[r.Rcode], r.AuthenticatedData, do, sigs)
	if len(ips) > 0 {
		fmt.Fprintf(&b, "\n    解析结果: %s", strings.Join(ips, ", "))
	}
	if sigInfo != "" {
		fmt.Fprintf(&b, "\n    签名信息: %s", sigInfo)
	}
	switch {
	case r.AuthenticatedData:
		b.WriteString("\n    结论: ✓ 递归服务器已完成 DNSSEC 密码学验证（AD=1）")
	case sigs > 0:
		b.WriteString("\n    结论: ⚠ 收到 RRSIG 签名但 AD=0，递归服务器未开启或未通过验证")
	default:
		b.WriteString("\n    结论: 未返回 DNSSEC 签名（该域名未签名，或服务器不支持 DNSSEC）")
	}
	return b.String()
}

// secureDNSProbe 汇总执行已启用的加密 DNS 与 DNSSEC 检查。
func secureDNSProbe(domain string) string {
	var out []string
	if sdnscfg.doh {
		if s, err := dohQuery(domain, sdnscfg.dohURL, sdnscfg.qtype, sdnscfg.timeout); err != nil {
			out = append(out, fmt.Sprintf("  DoH (%s):\t失败: %v", sdnscfg.dohURL, err))
		} else {
			out = append(out, s)
		}
	}
	if sdnscfg.dot {
		if s, err := dotQuery(domain, sdnscfg.dotSrv, sdnscfg.qtype, sdnscfg.timeout); err != nil {
			out = append(out, fmt.Sprintf("  DoT (%s):\t失败: %v", sdnscfg.dotSrv, err))
		} else {
			out = append(out, s)
		}
	}
	if sdnscfg.dnssec {
		out = append(out, dnssecProbe(domain, dnsServer, sdnscfg.qtype, sdnscfg.timeout))
	}
	return strings.Join(out, "\n")
}
