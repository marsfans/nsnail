package main

// HTTP/HTTPS 探测：用标准库 net/http 探测 Web 服务的可用性与性能。
// 输出状态码、响应时间（TTFB）、完整耗时、TLS 握手耗时、重定向链、服务器标识。
// 补齐本工具缺失的 L7 视角：能解析、能 ping 通，但页面打不开/返回 403 时用它定位。

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"
)

type httpProbeConfig struct {
	enabled  bool
	method   string
	timeout  time.Duration
	insecure bool
	showBody bool
}

var hcfg httpProbeConfig

// httpProbe 对 URL 做一次 HTTP 探测，返回多行摘要。
func httpProbe(rawURL string) string {
	url := normalizeHTTPURL(rawURL)

	var b strings.Builder
	fmt.Fprintf(&b, "  HTTP:\t%s", url)

	// 记录各阶段耗时
	var (
		dnsStart, dnsDone   time.Time
		tlsStart, tlsDone   time.Time
		connTime            time.Time
		reqStart, firstByte time.Time
	)

	tr := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) { dnsStart = time.Now() },
		DNSDone: func(info httptrace.DNSDoneInfo) {
			dnsDone = time.Now()
			if dnsStart.IsZero() {
				dnsStart = dnsDone
			}
		},
		TLSHandshakeStart: func() { tlsStart = time.Now() },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { tlsDone = time.Now() },
		GotConn:           func(info httptrace.GotConnInfo) { connTime = time.Now() },
		GotFirstResponseByte: func() {
			if firstByte.IsZero() {
				firstByte = time.Now()
			}
		},
	}

	req, err := http.NewRequest(hcfg.method, url, nil)
	if err != nil {
		return fmt.Sprintf("  HTTP:\t构造请求失败: %v", err)
	}
	req.Header.Set("User-Agent", "nsnali/1.0 (+https://github.com/marsfans/nsnail)")
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), tr))

	client := &http.Client{
		Timeout: hcfg.timeout,
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: hcfg.insecure},
			DisableKeepAlives: true,
			DialContext: (&net.Dialer{
				Timeout:   hcfg.timeout,
				LocalAddr: localTCPAddr(nil),
			}).DialContext,
		},
	}

	// 手动跟随重定向，记录跳转链
	var chain []string
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("重定向超过 10 次")
		}
		chain = append(chain, fmt.Sprintf("%s → %s (%s)", via[len(via)-1].URL.String(), req.URL.String(), req.URL.Host))
		return nil
	}

	reqStart = time.Now()
	resp, err := client.Do(req)
	total := time.Since(reqStart)
	if err != nil {
		b.WriteString(fmt.Sprintf("\n    错误:       %v", err))
		// 仍输出已知的阶段耗时，便于判断卡在哪一步
		writePhaseTimes(&b, dnsStart, dnsDone, tlsStart, tlsDone, connTime, reqStart, firstByte, total)
		return b.String()
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))

	fmt.Fprintf(&b, "\n    状态码:     %d %s", resp.StatusCode, statusText(resp.StatusCode))
	fmt.Fprintf(&b, "\n    总耗时:     %.1f ms", float64(total.Microseconds())/1000)
	if !firstByte.IsZero() {
		ttfb := firstByte.Sub(reqStart)
		fmt.Fprintf(&b, "\n    TTFB:       %.1f ms", float64(ttfb.Microseconds())/1000)
	}
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		fmt.Fprintf(&b, "\n    TLS握手:    %.1f ms", float64(tlsDone.Sub(tlsStart).Microseconds())/1000)
	}
	if !dnsStart.IsZero() && !dnsDone.IsZero() {
		fmt.Fprintf(&b, "\n    DNS解析:    %.1f ms", float64(dnsDone.Sub(dnsStart).Microseconds())/1000)
	}
	if !connTime.IsZero() {
		fmt.Fprintf(&b, "\n    建立连接:   %.1f ms", float64(connTime.Sub(reqStart).Microseconds())/1000)
	}
	fmt.Fprintf(&b, "\n    响应大小:   %d 字节", len(body))
	if sv := resp.Header.Get("Server"); sv != "" {
		fmt.Fprintf(&b, "\n    Server:     %s", sv)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		fmt.Fprintf(&b, "\n    类型:       %s", ct)
	}
	if loc := resp.Header.Get("Location"); loc != "" && len(chain) == 0 {
		fmt.Fprintf(&b, "\n    跳转到:     %s", loc)
	}
	if len(chain) > 0 {
		fmt.Fprintf(&b, "\n    重定向(%d):  %s", len(chain), chain[len(chain)-1])
	}
	// 常见安全/服务头
	for _, h := range []struct{ k, label string }{
		{"Strict-Transport-Security", "HSTS"},
		{"Content-Security-Policy", "CSP"},
		{"X-Frame-Options", "X-Frame"},
		{"X-Content-Type-Options", "X-Content-Type"},
		{"X-XSS-Protection", "X-XSS"},
		{"Server", ""}, // 已单独输出
		{"Set-Cookie", ""},
	} {
		if h.label == "" {
			continue
		}
		if v := resp.Header.Get(h.k); v != "" {
			val := v
			if len(val) > 60 {
				val = val[:60] + "..."
			}
			fmt.Fprintf(&b, "\n    %-11s %s", h.label+":", val)
		}
	}
	if hcfg.showBody && len(body) > 0 {
		snippet := body
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		fmt.Fprintf(&b, "\n    响应片段:   %s", strings.ReplaceAll(strings.TrimSpace(string(snippet)), "\n", " "))
	}
	return b.String()
}

// writePhaseTimes 在请求失败时也输出已知的阶段耗时。
func writePhaseTimes(b *strings.Builder, dnsStart, dnsDone, tlsStart, tlsDone, connTime, reqStart, firstByte time.Time, total time.Duration) {
	if !dnsStart.IsZero() && !dnsDone.IsZero() {
		fmt.Fprintf(b, "\n    DNS解析:    %.1f ms", float64(dnsDone.Sub(dnsStart).Microseconds())/1000)
	}
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		fmt.Fprintf(b, "\n    TLS握手:    %.1f ms", float64(tlsDone.Sub(tlsStart).Microseconds())/1000)
	}
	if !firstByte.IsZero() {
		fmt.Fprintf(b, "\n    TTFB:       %.1f ms", float64(firstByte.Sub(reqStart).Microseconds())/1000)
	}
	fmt.Fprintf(b, "\n    总耗时:     %.1f ms", float64(total.Microseconds())/1000)
}

// normalizeHTTPURL 补全协议头。
func normalizeHTTPURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return raw
	}
	if !strings.HasPrefix(raw, "http://") && !strings.HasPrefix(raw, "https://") {
		// 带端口或路径的按 http 处理，纯域名默认按 https
		if strings.Contains(raw, ":") && !strings.Contains(raw, "://") {
			return "http://" + raw
		}
		return "https://" + raw
	}
	return raw
}

// statusText 返回常见状态码的中文说明。
func statusText(code int) string {
	switch {
	case code < 200:
		return "信息"
	case code < 300:
		return "成功"
	case code < 400:
		return "重定向"
	case code < 500:
		return "客户端错误"
	case code < 600:
		return "服务器错误"
	}
	return ""
}

// appendHTTP 把 HTTP 探测结果追加到 line 后返回。
func appendHTTP(line, target string) string {
	return line + "\n" + httpProbe(target)
}
