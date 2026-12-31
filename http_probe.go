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

// httpProbeResult 是 HTTP 探测的结构化结果，供文本渲染、报告与批量巡检复用。
type httpProbeResult struct {
	URL           string            `json:"url"`
	Err           string            `json:"error,omitempty"`
	StatusCode    int               `json:"status_code,omitempty"`
	TotalMs       float64           `json:"total_ms"`
	TTFBms        float64           `json:"ttfb_ms,omitempty"`
	TLSMs         float64           `json:"tls_ms,omitempty"`
	DNSMs         float64           `json:"dns_ms,omitempty"`
	ConnMs        float64           `json:"conn_ms,omitempty"`
	Size          int               `json:"size_bytes,omitempty"`
	Server        string            `json:"server,omitempty"`
	ContentType   string            `json:"content_type,omitempty"`
	Location      string            `json:"location,omitempty"`
	RedirectChain []string          `json:"redirect_chain,omitempty"`
	Headers       map[string]string `json:"headers,omitempty"`
	BodySnippet   string            `json:"body_snippet,omitempty"`
}

// probeHTTP 执行一次 HTTP 探测并返回结构化结果。
func probeHTTP(rawURL string) *httpProbeResult {
	url := normalizeHTTPURL(rawURL)
	res := &httpProbeResult{URL: url, Headers: map[string]string{}}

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
		res.Err = fmt.Sprintf("构造请求失败: %v", err)
		return res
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
	res.TotalMs = ms(total)
	res.RedirectChain = chain
	if err != nil {
		res.Err = err.Error()
		res.fillPhase(dnsStart, dnsDone, tlsStart, tlsDone, connTime, reqStart, firstByte)
		return res
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.fillPhase(dnsStart, dnsDone, tlsStart, tlsDone, connTime, reqStart, firstByte)
	res.StatusCode = resp.StatusCode
	res.Size = len(body)
	res.Server = resp.Header.Get("Server")
	res.ContentType = resp.Header.Get("Content-Type")
	res.Location = resp.Header.Get("Location")
	for _, h := range []struct{ k, label string }{
		{"Strict-Transport-Security", "HSTS"},
		{"Content-Security-Policy", "CSP"},
		{"X-Frame-Options", "X-Frame"},
		{"X-Content-Type-Options", "X-Content-Type"},
		{"X-XSS-Protection", "X-XSS"},
	} {
		if v := resp.Header.Get(h.k); v != "" {
			res.Headers[h.label] = v
		}
	}
	if hcfg.showBody && len(body) > 0 {
		snippet := body
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		res.BodySnippet = strings.ReplaceAll(strings.TrimSpace(string(snippet)), "\n", " ")
	}
	return res
}

func (r *httpProbeResult) fillPhase(dnsStart, dnsDone, tlsStart, tlsDone, connTime, reqStart, firstByte time.Time) {
	if !dnsStart.IsZero() && !dnsDone.IsZero() {
		r.DNSMs = ms(dnsDone.Sub(dnsStart))
	}
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		r.TLSMs = ms(tlsDone.Sub(tlsStart))
	}
	if !connTime.IsZero() {
		r.ConnMs = ms(connTime.Sub(reqStart))
	}
	if !firstByte.IsZero() {
		r.TTFBms = ms(firstByte.Sub(reqStart))
	}
}

// httpProbe 对 URL 做一次 HTTP 探测，返回多行摘要。
func httpProbe(rawURL string) string {
	res := probeHTTP(rawURL)
	var b strings.Builder
	fmt.Fprintf(&b, "  HTTP:\t%s", res.URL)
	if res.Err != "" {
		fmt.Fprintf(&b, "\n    错误:       %s", res.Err)
		writePhaseTimes(&b, res)
		return b.String()
	}
	fmt.Fprintf(&b, "\n    状态码:     %d %s", res.StatusCode, statusText(res.StatusCode))
	fmt.Fprintf(&b, "\n    总耗时:     %.1f ms", res.TotalMs)
	if res.TTFBms > 0 {
		fmt.Fprintf(&b, "\n    TTFB:       %.1f ms", res.TTFBms)
	}
	if res.TLSMs > 0 {
		fmt.Fprintf(&b, "\n    TLS握手:    %.1f ms", res.TLSMs)
	}
	if res.DNSMs > 0 {
		fmt.Fprintf(&b, "\n    DNS解析:    %.1f ms", res.DNSMs)
	}
	if res.ConnMs > 0 {
		fmt.Fprintf(&b, "\n    建立连接:   %.1f ms", res.ConnMs)
	}
	fmt.Fprintf(&b, "\n    响应大小:   %d 字节", res.Size)
	if res.Server != "" {
		fmt.Fprintf(&b, "\n    Server:     %s", res.Server)
	}
	if res.ContentType != "" {
		fmt.Fprintf(&b, "\n    类型:       %s", res.ContentType)
	}
	if res.Location != "" && len(res.RedirectChain) == 0 {
		fmt.Fprintf(&b, "\n    跳转到:     %s", res.Location)
	}
	if len(res.RedirectChain) > 0 {
		fmt.Fprintf(&b, "\n    重定向(%d):  %s", len(res.RedirectChain), res.RedirectChain[len(res.RedirectChain)-1])
	}
	for _, label := range []string{"HSTS", "CSP", "X-Frame", "X-Content-Type", "X-XSS"} {
		if v, ok := res.Headers[label]; ok && v != "" {
			val := v
			if len(val) > 60 {
				val = val[:60] + "..."
			}
			fmt.Fprintf(&b, "\n    %-11s %s", label+":", val)
		}
	}
	if res.BodySnippet != "" {
		fmt.Fprintf(&b, "\n    响应片段:   %s", res.BodySnippet)
	}
	return b.String()
}

// writePhaseTimes 在请求失败时也输出已知的阶段耗时。
func writePhaseTimes(b *strings.Builder, res *httpProbeResult) {
	if res.DNSMs > 0 {
		fmt.Fprintf(b, "\n    DNS解析:    %.1f ms", res.DNSMs)
	}
	if res.TLSMs > 0 {
		fmt.Fprintf(b, "\n    TLS握手:    %.1f ms", res.TLSMs)
	}
	if res.TTFBms > 0 {
		fmt.Fprintf(b, "\n    TTFB:       %.1f ms", res.TTFBms)
	}
	fmt.Fprintf(b, "\n    总耗时:     %.1f ms", res.TotalMs)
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
