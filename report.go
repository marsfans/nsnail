package main

// 一键体检报告：把 DNS、归属地、ASN、PTR、ping、tcping、HTTP、证书、路由、DNSSEC、MTU
// 串成一份 Markdown 或 HTML 报告，自动给出结论与建议，适合直接贴工单或存档。

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type reportConfig struct {
	enabled bool
	html    bool
	out     string
	ping    bool
	http    bool
	cert    bool
	route   bool
	dnssec  bool
	mtu     bool
}

var repcfg reportConfig

type reportIP struct {
	IP       string
	Region   string
	ASN      string
	ASNName  string
	PTR      string
	PingAvg  float64
	PingLoss float64
	PingOK   bool
	TCPOK    bool
	TCPMs    float64
	MTU      int
}

type reportData struct {
	Target      string           `json:"target"`
	GeneratedAt time.Time        `json:"generated_at"`
	CNAME       []string         `json:"cname,omitempty"`
	A           []string         `json:"a,omitempty"`
	AAAA        []string         `json:"aaaa,omitempty"`
	IPs         []reportIP       `json:"ips,omitempty"`
	HTTP        *httpProbeResult `json:"http,omitempty"`
	CertSubject string           `json:"cert_subject,omitempty"`
	CertIssuer  string           `json:"cert_issuer,omitempty"`
	CertExpire  string           `json:"cert_expire,omitempty"`
	CertDays    int              `json:"cert_days,omitempty"`
	CertErr     string           `json:"cert_error,omitempty"`
	Route       string           `json:"route,omitempty"`
	DNSSEC      string           `json:"dnssec,omitempty"`
	Findings    []string         `json:"findings"`
}

// queryRecords 用全局 DNS 客户端查询指定记录类型，返回字符串形式的值。
func queryRecords(domain string, qt uint16) []string {
	c := dnsClient
	if c == nil {
		c = &dns.Client{Timeout: 3 * time.Second}
	}
	server := dnsServer
	if server == "" {
		server = "223.5.5.5:53"
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), qt)
	m.RecursionDesired = true
	r, _, err := c.Exchange(m, server)
	if err != nil {
		return nil
	}
	var out []string
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if qt == dns.TypeA {
				out = append(out, v.A.String())
			}
		case *dns.AAAA:
			if qt == dns.TypeAAAA {
				out = append(out, v.AAAA.String())
			}
		case *dns.CNAME:
			if qt == dns.TypeCNAME {
				out = append(out, strings.TrimSuffix(v.Target, "."))
			}
		}
	}
	return out
}

// collectReport 采集目标的体检数据。
func collectReport(target string) *reportData {
	d := &reportData{Target: target, GeneratedAt: time.Now()}

	if net.ParseIP(target) != nil {
		if net.ParseIP(target).To4() != nil {
			d.A = []string{target}
		} else {
			d.AAAA = []string{target}
		}
	} else {
		d.CNAME = queryRecords(target, dns.TypeCNAME)
		d.A = queryRecords(target, dns.TypeA)
		d.AAAA = queryRecords(target, dns.TypeAAAA)
	}

	allIPs := append(append([]string{}, d.A...), d.AAAA...)
	for _, ip := range allIPs {
		info := reportIP{IP: ip, Region: region(ip)}
		if asn := lookupASN(ip); asn != nil {
			info.ASN = "AS" + strings.TrimPrefix(asn.AS, "AS")
			info.ASNName = asn.Name
		}
		info.PTR = reversePTR(ip)
		if repcfg.ping {
			if r, err := pingIP(ip); err == nil {
				info.PingOK = true
				info.PingAvg = ms(r.Avg)
				info.PingLoss = r.Loss
			}
		}
		if ok, rtt := tcpPingOnce(ip, 443, tcpcfg.timeout); ok {
			info.TCPOK = true
			info.TCPMs = rtt
		}
		if repcfg.mtu && net.ParseIP(ip).To4() != nil {
			if res := probeMTU(ip); res.Err == "" {
				info.MTU = res.Final
			}
		}
		d.IPs = append(d.IPs, info)
	}

	if repcfg.http && net.ParseIP(target) == nil {
		d.HTTP = probeHTTP("https://" + target)
		if d.HTTP.Err != "" {
			d.HTTP = probeHTTP("http://" + target)
		}
	}
	if repcfg.cert && net.ParseIP(target) == nil {
		days, subject, issuer, expire, err := certDetailFor(target, 443, certcfg.timeout, true)
		if err != nil {
			d.CertErr = err.Error()
		} else {
			d.CertDays = days
			d.CertSubject = subject
			d.CertIssuer = issuer
			d.CertExpire = expire
		}
	}
	if repcfg.route {
		d.Route = routeProbe(target)
	}
	if repcfg.dnssec && net.ParseIP(target) == nil {
		d.DNSSEC = dnssecProbe(target, dnsServer, dns.TypeA, 3*time.Second)
	}
	d.Findings = buildFindings(d)
	return d
}

// certDetailFor 获取证书的主题/颁发者/到期时间与剩余天数。
func certDetailFor(host string, port int, timeout time.Duration, insecure bool) (days int, subject, issuer, expire string, err error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure,
	})
	if err != nil {
		return 0, "", "", "", err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return 0, "", "", "", fmt.Errorf("未获取到证书")
	}
	c := state.PeerCertificates[0]
	return int(time.Until(c.NotAfter).Hours() / 24),
		c.Subject.String(), c.Issuer.String(), c.NotAfter.Format("2006-01-02"), nil
}

// buildFindings 根据采集结果生成结论列表。
func buildFindings(d *reportData) []string {
	var out []string
	if len(d.A) == 0 && len(d.AAAA) == 0 {
		out = append(out, "目标没有可用的 A/AAAA 解析记录")
	}
	if d.CertErr != "" {
		out = append(out, "HTTPS 证书获取失败: "+d.CertErr)
	} else if d.CertDays != 0 {
		if d.CertDays < 0 {
			out = append(out, fmt.Sprintf("HTTPS 证书已过期 %d 天", -d.CertDays))
		} else if d.CertDays <= 30 {
			out = append(out, fmt.Sprintf("HTTPS 证书将在 %d 天后过期，建议尽快续期", d.CertDays))
		}
	}
	if d.HTTP != nil && d.HTTP.Err != "" {
		out = append(out, "HTTP/HTTPS 探测失败: "+d.HTTP.Err)
	} else if d.HTTP != nil && d.HTTP.StatusCode >= 400 {
		out = append(out, fmt.Sprintf("HTTP 返回 %d（%s）", d.HTTP.StatusCode, statusText(d.HTTP.StatusCode)))
	}
	for _, ip := range d.IPs {
		if ip.PingOK && ip.PingLoss > 0 {
			out = append(out, fmt.Sprintf("%s ICMP 丢包 %.0f%%", ip.IP, ip.PingLoss))
		}
		if !ip.TCPOK {
			if parsed := net.ParseIP(ip.IP); parsed != nil && parsed.To4() == nil {
				out = append(out, fmt.Sprintf("IPv6 地址 %s 的 TCP/443 不可达（当前环境可能无 IPv6 出口）", ip.IP))
			} else {
				out = append(out, fmt.Sprintf("%s 的 TCP/443 不可达", ip.IP))
			}
		}
	}
	if len(out) == 0 {
		out = append(out, "未发现明显异常")
	}
	return out
}

// renderReportMarkdown 生成 Markdown 报告。
func renderReportMarkdown(d *reportData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 网络体检报告: %s\n\n", d.Target)
	fmt.Fprintf(&b, "- 生成时间: %s\n", d.GeneratedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- 目标: `%s`\n\n", d.Target)

	b.WriteString("## 结论\n\n")
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "- %s\n", f)
	}
	b.WriteString("\n")

	b.WriteString("## DNS 解析\n\n")
	if len(d.CNAME) > 0 {
		fmt.Fprintf(&b, "- CNAME: %s\n", strings.Join(d.CNAME, ", "))
	}
	if len(d.A) > 0 {
		fmt.Fprintf(&b, "- A: %s\n", strings.Join(d.A, ", "))
	}
	if len(d.AAAA) > 0 {
		fmt.Fprintf(&b, "- AAAA: %s\n", strings.Join(d.AAAA, ", "))
	}
	if len(d.CNAME)+len(d.A)+len(d.AAAA) == 0 {
		b.WriteString("- 无解析记录\n")
	}
	b.WriteString("\n")

	if len(d.IPs) > 0 {
		b.WriteString("## IP 明细\n\n")
		b.WriteString("| IP | 归属地 | ASN | PTR | Ping | TCP/443 | MTU |\n")
		b.WriteString("|---|---|---|---|---|---|---|\n")
		for _, ip := range d.IPs {
			ping := "-"
			if ip.PingOK {
				ping = fmt.Sprintf("%.1fms / %.0f%%", ip.PingAvg, ip.PingLoss)
			}
			tcp := "-"
			if ip.TCPOK {
				tcp = fmt.Sprintf("%.1fms", ip.TCPMs)
			} else {
				tcp = "不可达"
			}
			mtu := "-"
			if ip.MTU > 0 {
				mtu = fmt.Sprintf("%d", ip.MTU)
			}
			asn := "-"
			if ip.ASN != "" {
				asn = ip.ASN + " " + ip.ASNName
			}
			ptr := ip.PTR
			if ptr == "" {
				ptr = "-"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				ip.IP, ip.Region, asn, ptr, ping, tcp, mtu)
		}
		b.WriteString("\n")
	}

	if d.HTTP != nil {
		b.WriteString("## HTTP/HTTPS\n\n")
		if d.HTTP.Err != "" {
			fmt.Fprintf(&b, "- 错误: %s\n\n", d.HTTP.Err)
		} else {
			fmt.Fprintf(&b, "- URL: %s\n", d.HTTP.URL)
			fmt.Fprintf(&b, "- 状态码: %d %s\n", d.HTTP.StatusCode, statusText(d.HTTP.StatusCode))
			fmt.Fprintf(&b, "- 总耗时: %.1f ms（TTFB %.1f ms，TLS %.1f ms）\n", d.HTTP.TotalMs, d.HTTP.TTFBms, d.HTTP.TLSMs)
			if d.HTTP.Server != "" {
				fmt.Fprintf(&b, "- Server: %s\n", d.HTTP.Server)
			}
			if d.HTTP.Server == "" {
				b.WriteString("- Server: -\n")
			}
			b.WriteString("\n")
		}
	}

	if d.CertDays != 0 || d.CertErr != "" {
		b.WriteString("## HTTPS 证书\n\n")
		if d.CertErr != "" {
			fmt.Fprintf(&b, "- 获取失败: %s\n\n", d.CertErr)
		} else {
			fmt.Fprintf(&b, "- 主题: %s\n", d.CertSubject)
			fmt.Fprintf(&b, "- 颁发者: %s\n", d.CertIssuer)
			fmt.Fprintf(&b, "- 到期: %s（剩余 %d 天）\n\n", d.CertExpire, d.CertDays)
		}
	}

	if d.Route != "" {
		b.WriteString("## 本机路由\n\n```\n")
		b.WriteString(strings.TrimSpace(d.Route))
		b.WriteString("\n```\n\n")
	}
	if d.DNSSEC != "" {
		b.WriteString("## DNSSEC\n\n```\n")
		b.WriteString(strings.TrimSpace(d.DNSSEC))
		b.WriteString("\n```\n\n")
	}
	return b.String()
}

// renderReportHTML 生成单文件 HTML 报告（内联样式，可直接分享）。
func renderReportHTML(d *reportData) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\n")
	fmt.Fprintf(&b, "<title>网络体检报告 - %s</title>\n", htmlEscape(d.Target))
	b.WriteString(`<style>
body{font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:#f5f7fa;color:#1f2937}
.wrap{max-width:960px;margin:0 auto;padding:32px 20px}
h1{font-size:24px;margin:0 0 6px}h2{font-size:17px;margin:28px 0 10px;color:#111827}
.meta{color:#6b7280;font-size:13px;margin-bottom:20px}
.card{background:#fff;border-radius:10px;padding:18px 20px;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:16px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eef0f4;vertical-align:top}
th{color:#6b7280;font-weight:600;background:#fafbfc}
.ok{color:#059669;font-weight:600}.warn{color:#d97706;font-weight:600}.bad{color:#dc2626;font-weight:600}
pre{background:#f8fafc;padding:12px;border-radius:8px;overflow:auto;font-size:12px;margin:0}
ul{margin:0;padding-left:18px}li{margin:4px 0}
</style></head><body><div class="wrap">` + "\n")
	fmt.Fprintf(&b, "<h1>网络体检报告: %s</h1>\n", htmlEscape(d.Target))
	fmt.Fprintf(&b, "<div class=\"meta\">生成时间 %s</div>\n", d.GeneratedAt.Format("2006-01-02 15:04:05"))

	// 结论
	b.WriteString("<div class=\"card\"><h2>结论</h2><ul>")
	for _, f := range d.Findings {
		cls := "ok"
		if strings.Contains(f, "失败") || strings.Contains(f, "过期") || strings.Contains(f, "不可达") || strings.Contains(f, "没有") {
			cls = "bad"
		} else if strings.Contains(f, "即将") || strings.Contains(f, "丢包") || strings.Contains(f, "HTTP 返回") {
			cls = "warn"
		}
		fmt.Fprintf(&b, "<li class=\"%s\">%s</li>", cls, htmlEscape(f))
	}
	b.WriteString("</ul></div>\n")

	// DNS
	b.WriteString("<div class=\"card\"><h2>DNS 解析</h2><table><tr><th>类型</th><th>值</th></tr>")
	row := func(k string, vals []string) {
		if len(vals) == 0 {
			return
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td></tr>", k, htmlEscape(strings.Join(vals, ", ")))
	}
	row("CNAME", d.CNAME)
	row("A", d.A)
	row("AAAA", d.AAAA)
	if len(d.CNAME)+len(d.A)+len(d.AAAA) == 0 {
		b.WriteString("<tr><td colspan=\"2\">无解析记录</td></tr>")
	}
	b.WriteString("</table></div>\n")

	if len(d.IPs) > 0 {
		b.WriteString("<div class=\"card\"><h2>IP 明细</h2><table><tr><th>IP</th><th>归属地</th><th>ASN</th><th>PTR</th><th>Ping</th><th>TCP/443</th><th>MTU</th></tr>")
		for _, ip := range d.IPs {
			ping := "-"
			if ip.PingOK {
				ping = fmt.Sprintf("%.1fms / %.0f%%", ip.PingAvg, ip.PingLoss)
			}
			tcp := "<span class=\"bad\">不可达</span>"
			if ip.TCPOK {
				tcp = fmt.Sprintf("%.1fms", ip.TCPMs)
			}
			mtu := "-"
			if ip.MTU > 0 {
				mtu = fmt.Sprintf("%d", ip.MTU)
			}
			asn := "-"
			if ip.ASN != "" {
				asn = ip.ASN + " " + ip.ASNName
			}
			ptr := ip.PTR
			if ptr == "" {
				ptr = "-"
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
				htmlEscape(ip.IP), htmlEscape(ip.Region), htmlEscape(asn), htmlEscape(ptr), ping, tcp, mtu)
		}
		b.WriteString("</table></div>\n")
	}

	if d.HTTP != nil {
		b.WriteString("<div class=\"card\"><h2>HTTP/HTTPS</h2><table>")
		if d.HTTP.Err != "" {
			fmt.Fprintf(&b, "<tr><td class=\"bad\">错误</td><td>%s</td></tr>", htmlEscape(d.HTTP.Err))
		} else {
			fmt.Fprintf(&b, "<tr><td>URL</td><td>%s</td></tr>", htmlEscape(d.HTTP.URL))
			fmt.Fprintf(&b, "<tr><td>状态码</td><td>%d %s</td></tr>", d.HTTP.StatusCode, statusText(d.HTTP.StatusCode))
			fmt.Fprintf(&b, "<tr><td>耗时</td><td>%.1f ms（TTFB %.1f ms，TLS %.1f ms）</td></tr>", d.HTTP.TotalMs, d.HTTP.TTFBms, d.HTTP.TLSMs)
			fmt.Fprintf(&b, "<tr><td>Server</td><td>%s</td></tr>", htmlEscape(d.HTTP.Server))
		}
		b.WriteString("</table></div>\n")
	}

	if d.CertDays != 0 || d.CertErr != "" {
		b.WriteString("<div class=\"card\"><h2>HTTPS 证书</h2><table>")
		if d.CertErr != "" {
			fmt.Fprintf(&b, "<tr><td class=\"bad\">获取失败</td><td>%s</td></tr>", htmlEscape(d.CertErr))
		} else {
			fmt.Fprintf(&b, "<tr><td>主题</td><td>%s</td></tr>", htmlEscape(d.CertSubject))
			fmt.Fprintf(&b, "<tr><td>颁发者</td><td>%s</td></tr>", htmlEscape(d.CertIssuer))
			fmt.Fprintf(&b, "<tr><td>到期</td><td>%s（剩余 %d 天）</td></tr>", htmlEscape(d.CertExpire), d.CertDays)
		}
		b.WriteString("</table></div>\n")
	}
	if d.Route != "" {
		fmt.Fprintf(&b, "<div class=\"card\"><h2>本机路由</h2><pre>%s</pre></div>\n", htmlEscape(strings.TrimSpace(d.Route)))
	}
	if d.DNSSEC != "" {
		fmt.Fprintf(&b, "<div class=\"card\"><h2>DNSSEC</h2><pre>%s</pre></div>\n", htmlEscape(strings.TrimSpace(d.DNSSEC)))
	}
	b.WriteString("</div></body></html>\n")
	return b.String()
}

// htmlEscape 做最小化 HTML 转义。
func htmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// runReport 生成并输出体检报告。
func runReport(target string) error {
	d := collectReport(target)
	var content string
	switch ocfg.format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(d)
	case "jsonl":
		out := jsonlOut
		if out == nil {
			out = os.Stdout
		}
		return json.NewEncoder(out).Encode(d)
	}
	if repcfg.html {
		content = renderReportHTML(d)
	} else {
		content = renderReportMarkdown(d)
	}
	if repcfg.out != "" && repcfg.out != "-" {
		if err := os.WriteFile(repcfg.out, []byte(content), 0o644); err != nil {
			return err
		}
		fmt.Printf("报告已写入: %s\n", repcfg.out)
		return nil
	}
	fmt.Print(content)
	return nil
}
