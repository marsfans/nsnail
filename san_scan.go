package main

// 证书 SAN 反查（资产测绘）：读取目标站点的 TLS 证书，从 Subject Alternative Name
// 扩展字段中提取所有关联域名，并逐个反查解析结果。
// 一次输入即可挖出一批同证书覆盖的域名——这是本工具做资产测绘的核心入口。

import (
	"crypto/tls"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

type sanScanConfig struct {
	enabled  bool
	port     int
	timeout  time.Duration
	insecure bool
	limit    int
	resolve  bool
}

var sancfg sanScanConfig

// sanResult 表示一个 SAN 域名的反查结果。
type sanResult struct {
	Domain string
	IPs    []string
	Err    string
}

// sanLookup 对目标做 TLS 握手，取出证书里的所有 SAN 域名。
func sanLookup(host string) ([]string, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", sancfg.port))
	dialer := &net.Dialer{Timeout: sancfg.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: sancfg.insecure,
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("未获取到证书")
	}
	cert := state.PeerCertificates[0]

	// 汇总 SAN 与 CN，过滤通配符域名（*.example.com 无法直接解析）
	seen := map[string]bool{}
	var names []string
	add := func(n string) {
		n = strings.TrimSpace(strings.TrimSuffix(n, "."))
		if n == "" || seen[n] {
			return
		}
		seen[n] = true
		names = append(names, n)
	}
	for _, n := range cert.DNSNames {
		add(n)
	}
	if cert.Subject.CommonName != "" {
		add(cert.Subject.CommonName)
	}
	// 通配符取其基域尝试解析
	for _, n := range append([]string{}, names...) {
		if strings.HasPrefix(n, "*.") {
			base := strings.TrimPrefix(n, "*.")
			if !seen[base] {
				seen[base] = true
				names = append(names, base)
			}
		}
	}
	sort.SliceStable(names, func(i, j int) bool {
		// 通配符域名排后面，具体域名优先展示
		return !strings.HasPrefix(names[i], "*.") && strings.HasPrefix(names[j], "*.")
	})
	return names, nil
}

// sanScan 反查 SAN 域名并解析，返回多行文本。
func sanScan(host string) string {
	names, err := sanLookup(host)
	if err != nil {
		return fmt.Sprintf("  SAN:\t连接失败 (%s): %v", net.JoinHostPort(host, fmt.Sprintf("%d", sancfg.port)), err)
	}
	if len(names) == 0 {
		return "  SAN:\t证书中未包含域名"
	}

	// 限制展示数量
	shown := names
	truncated := 0
	if sancfg.limit > 0 && len(shown) > sancfg.limit {
		truncated = len(shown) - sancfg.limit
		shown = shown[:sancfg.limit]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "  SAN:\t共 %d 个域名", len(names))
	for _, n := range shown {
		b.WriteString("\n")
		if !sancfg.resolve {
			fmt.Fprintf(&b, "    %s", n)
			continue
		}
		if strings.HasPrefix(n, "*.") {
			// 通配符域名本身无法解析，只标注其覆盖的根域
			fmt.Fprintf(&b, "    %-40s 通配符 (覆盖 %s)", n, strings.TrimPrefix(n, "*."))
			continue
		}
		ips := resolveA(n)
		if len(ips) == 0 {
			fmt.Fprintf(&b, "    %-40s 解析失败", n)
		} else {
			fmt.Fprintf(&b, "    %-40s %s", n, strings.Join(ips, ", "))
		}
	}
	if truncated > 0 {
		fmt.Fprintf(&b, "\n    ...另有 %d 个域名（用 -san-limit 调整显示数量）", truncated)
	}
	return b.String()
}

// appendSAN 把 SAN 反查结果追加到 line 后返回。
func appendSAN(line, host string) string {
	return line + "\n" + sanScan(host)
}
