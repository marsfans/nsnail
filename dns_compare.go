package main

// 多 DNS 对比：并发向多个 DNS 服务器查询同一域名，对比返回结果的一致性与响应延迟。
// 用途：
//   1. 判断解析结果是否稳定（不同服务器返回不同 IP 可能是 CDN 轮询，也可能是投毒）
//   2. 找出最快的 DNS 服务器
//   3. 排查 DNS 污染 / 劫持（国内公共 DNS 被劫持时会返回异常 IP）

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type dnsCompareConfig struct {
	enabled  bool
	servers  []string
	timeout  time.Duration
	qtype    uint16
	repeat   int
	showWarn bool
}

var dcmp dnsCompareConfig

// dnsResult 单个 DNS 服务器的查询结果。
type dnsResult struct {
	Server  string
	IPs     []string
	RTT     time.Duration
	Err     string
	Rcode   string
}

// dnsCompare 并发查询多个 DNS 服务器并对比结果，返回多行文本。
func dnsCompare(domain string) string {
	servers := dcmp.servers
	if len(servers) == 0 {
		servers = []string{"223.5.5.5", "119.29.29.29", "114.114.114.114", "8.8.8.8", "1.1.1.1"}
	}

	results := make([]dnsResult, len(servers))
	var wg sync.WaitGroup
	for i, srv := range servers {
		wg.Add(1)
		go func(idx int, server string) {
			defer wg.Done()
			results[idx] = queryOneDNS(domain, server)
		}(i, srv)
	}
	wg.Wait()

	// 按延迟排序，便于看出哪个最快
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Err != "" {
			return false
		}
		if results[j].Err != "" {
			return true
		}
		return results[i].RTT < results[j].RTT
	})

	var b strings.Builder
	fmt.Fprintf(&b, "  DNS对比:\t%s (%s, %d 个服务器)", domain, dns.TypeToString[dcmp.qtype], len(servers))

	// 统计各 IP 被多少个服务器返回
	ipCount := map[string]int{}
	okCount := 0
	for _, r := range results {
		if r.Err == "" {
			okCount++
			for _, ip := range r.IPs {
				ipCount[ip]++
			}
		}
	}

	for _, r := range results {
		b.WriteString("\n")
		if r.Err != "" {
			fmt.Fprintf(&b, "    %-22s 查询失败: %s", r.Server, r.Err)
			continue
		}
		ips := strings.Join(r.IPs, ", ")
		if ips == "" {
			ips = "(无记录)"
		}
		fmt.Fprintf(&b, "    %-22s %6.1f ms  %s", r.Server, float64(r.RTT.Microseconds())/1000, ips)
	}

	// 一致性判断
	if okCount > 1 {
		b.WriteString("\n")
		// 找出所有服务器都返回的 IP（共识 IP）
		consensus := []string{}
		for ip, c := range ipCount {
			if c == okCount {
				consensus = append(consensus, ip)
			}
		}
		sort.Strings(consensus)
		if len(consensus) > 0 {
			fmt.Fprintf(&b, "\n    一致性:     %d/%d 个服务器一致 (%s)", okCount, okCount, strings.Join(consensus, ", "))
		} else {
			fmt.Fprintf(&b, "\n    一致性:     各服务器结果完全不同（共 %d 个不同 IP）", len(ipCount))
			if dcmp.showWarn {
				fmt.Fprintf(&b, "\n    ⚠ 警告:     无共识 IP，可能是 CDN 轮询或 DNS 污染/劫持")
			}
		}
		// 列出分歧点：只被部分服务器返回的 IP
		partial := []string{}
		for ip, c := range ipCount {
			if c < okCount {
				partial = append(partial, fmt.Sprintf("%s(%d)", ip, c))
			}
		}
		if len(partial) > 0 {
			sort.Strings(partial)
			fmt.Fprintf(&b, "\n    分歧IP:     %s", strings.Join(partial, ", "))
		}
		// 最快服务器
		fastest := results[0]
		if fastest.Err == "" {
			fmt.Fprintf(&b, "\n    最快:       %s (%.1f ms)", fastest.Server, float64(fastest.RTT.Microseconds())/1000)
		}
	}
	return b.String()
}

// queryOneDNS 向单个服务器查询一条记录。
func queryOneDNS(domain, server string) dnsResult {
	res := dnsResult{Server: server}
	host, _, err := net.SplitHostPort(server)
	if err != nil {
		host = server
		server = net.JoinHostPort(server, "53")
	}
	res.Server = fmt.Sprintf("%s", host)

	c := &dns.Client{Timeout: dcmp.timeout}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dcmp.qtype)
	m.RecursionDesired = true

	var r *dns.Msg
	for i := 0; i < max(1, dcmp.repeat); i++ {
		start := time.Now()
		resp, _, err := c.Exchange(m, server)
		res.RTT = time.Since(start)
		if err != nil {
			res.Err = err.Error()
			continue
		}
		if resp.Truncated { // 截断时用 TCP 重试
			tc := &dns.Client{Net: "tcp", Timeout: dcmp.timeout}
			resp, _, err = tc.Exchange(m, server)
			if err != nil {
				res.Err = err.Error()
				continue
			}
		}
		r = resp
		break
	}
	if r == nil {
		if res.Err == "" {
			res.Err = "无响应"
		}
		return res
	}
	if r.Rcode != dns.RcodeSuccess {
		res.Rcode = dns.RcodeToString[r.Rcode]
		res.Err = res.Rcode
		return res
	}
	seen := map[string]bool{}
	for _, rr := range r.Answer {
		switch v := rr.(type) {
		case *dns.A:
			s := v.A.String()
			if !seen[s] {
				seen[s] = true
				res.IPs = append(res.IPs, s)
			}
		case *dns.AAAA:
			s := v.AAAA.String()
			if !seen[s] {
				seen[s] = true
				res.IPs = append(res.IPs, s)
			}
		case *dns.CNAME:
			if v.Target != "" {
				res.IPs = append(res.IPs, "CNAME:"+strings.TrimSuffix(v.Target, "."))
			}
		}
	}
	return res
}

// appendDNSCompare 把多 DNS 对比结果追加到 line 后返回。
func appendDNSCompare(line, domain string) string {
	return line + "\n" + dnsCompare(domain)
}
