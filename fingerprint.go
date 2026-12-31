package main

// 服务指纹识别：连上开放端口后抓取 banner（服务端主动 greeting 或响应探测包），
// 识别出具体服务与版本号。
// 定位方法：端口扫描告诉你"80 开着"，指纹识别告诉你"这是 nginx/1.24.0"。

import (
	"bufio"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type fingerprintConfig struct {
	enabled bool
	timeout time.Duration
	ports   string // 待识别端口规格
}

var fpcfg fingerprintConfig

// serviceFingerprint 描述一个服务指纹规则。
type serviceFingerprint struct {
	Port    int // 0 表示匹配任意端口
	Pattern *regexp.Regexp
	Service string
	Probe   []byte // 探测时要发送的字节（nil 表示只被动读取 banner）
}

// fingerprintRules 指纹规则表。顺序即匹配优先级。
var fingerprintRules = []serviceFingerprint{
	{Port: 22, Pattern: regexp.MustCompile(`^SSH-([\d.]+)-(.*)$`), Service: "OpenSSH", Probe: []byte("SSH-2.0-probe\r\n")},
	{Port: 21, Pattern: regexp.MustCompile(`^220[- ](.*)$`), Service: "FTP"},
	{Port: 25, Pattern: regexp.MustCompile(`^220[- ](.*)$`), Service: "SMTP"},
	{Port: 110, Pattern: regexp.MustCompile(`^\+OK (.*)$`), Service: "POP3"},
	{Port: 143, Pattern: regexp.MustCompile(`^\* OK (.*)$`), Service: "IMAP"},
	{Port: 3306, Pattern: regexp.MustCompile(`^(.*)\x00`), Service: "MySQL"},
	{Port: 6379, Pattern: regexp.MustCompile(`^(-ERR .*|PONG)`), Service: "Redis", Probe: []byte("PING\r\n")},
	{Port: 5432, Pattern: regexp.MustCompile(`^E\x00`), Service: "PostgreSQL"},
	{Port: 27017, Pattern: regexp.MustCompile(`^(.*)$`), Service: "MongoDB"},
	{Port: 11211, Pattern: regexp.MustCompile(`^ERROR\r\n`), Service: "Memcached", Probe: []byte("stats\r\n")},
	{Port: 8080, Pattern: regexp.MustCompile(`^HTTP/[\d.]+ `), Service: "HTTP"},
	{Port: 9200, Pattern: regexp.MustCompile(`^\{.*"name"`), Service: "Elasticsearch"},
	{Port: 5601, Pattern: regexp.MustCompile(`^\{.*"version"`), Service: "Kibana"},
	{Port: 0, Pattern: regexp.MustCompile(`^HTTP/[\d.]+ \d{3}`), Service: "HTTP", Probe: []byte("GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")},
	{Port: 0, Pattern: regexp.MustCompile(`^SSH-([\d.]+)-(.*)$`), Service: "OpenSSH", Probe: []byte("SSH-2.0-probe\r\n")},
}

// serviceMatch 是一个命中的指纹结果。
type serviceMatch struct {
	Port    int
	Service string
	Version string
	Detail  string
}

// identifyService 连接目标端口并尝试识别服务。
func identifyService(host string, port int) *serviceMatch {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", addr, fpcfg.timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(fpcfg.timeout))

	// 逐条规则尝试：先用该端口的专用规则（只被动读），
	// 再用通用规则（发探测包）。
	for _, rule := range fingerprintRules {
		if rule.Port != 0 && rule.Port != port {
			continue
		}
		if rule.Probe != nil {
			// 需要发探测包，重开一次连接
			conn.Close()
			conn, err = net.DialTimeout("tcp", addr, fpcfg.timeout)
			if err != nil {
				return nil
			}
			conn.SetDeadline(time.Now().Add(fpcfg.timeout))
			conn.Write(rule.Probe)
		}
		banner := readBanner(conn, 512)
		if banner == "" {
			continue
		}
		if m := rule.Pattern.FindStringSubmatch(banner); m != nil {
			m2 := &serviceMatch{Port: port, Service: rule.Service}
			switch rule.Service {
			case "OpenSSH":
				if len(m) > 1 {
					m2.Version = "SSH-" + m[1]
				}
				if len(m) > 2 && strings.TrimSpace(m[2]) != "" {
					m2.Detail = strings.TrimSpace(m[2])
				}
			case "HTTP":
				m2.Detail = strings.TrimSpace(firstLine(banner))
			default:
				m2.Detail = strings.TrimSpace(firstLine(banner))
				if len(m) > 1 && strings.TrimSpace(m[1]) != "" {
					m2.Detail = strings.TrimSpace(m[1])
				}
			}
			return m2
		}
		// 规则不匹配时若已发过探测包，重开连接试下一条规则
		if rule.Probe != nil {
			conn.Close()
			conn, err = net.DialTimeout("tcp", addr, fpcfg.timeout)
			if err != nil {
				return nil
			}
			conn.SetDeadline(time.Now().Add(fpcfg.timeout))
		}
	}
	return nil
}

// readBanner 读取一段 banner 数据（可打印字符）。
func readBanner(conn net.Conn, max int) string {
	r := bufio.NewReader(conn)
	buf := make([]byte, max)
	n, _ := r.Read(buf)
	if n == 0 {
		return ""
	}
	// 只保留可打印部分
	var sb strings.Builder
	for _, b := range buf[:n] {
		if b == 0 {
			break // 二进制协议用 \0 分隔，之后无意义
		}
		if b < 32 || b > 126 {
			sb.WriteByte('.')
			continue
		}
		sb.WriteByte(b)
	}
	return sb.String()
}

// firstLine 取 banner 的第一行。
func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// fingerprintPorts 对给定端口列表逐个做指纹识别，返回按端口排序的结果。
func fingerprintPorts(host string, ports []int) []serviceMatch {
	var out []serviceMatch
	for _, p := range ports {
		if m := identifyService(host, p); m != nil {
			out = append(out, *m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// appendFingerprint 把指纹识别结果追加到 line 后返回。
func appendFingerprint(line, host string, ports []int) string {
	matches := fingerprintPorts(host, ports)
	if len(matches) == 0 {
		return line + "\n  服务:\t未识别"
	}
	var b strings.Builder
	b.WriteString(line)
	b.WriteString("\n  服务:")
	for _, m := range matches {
		fmt.Fprintf(&b, "\n    %-6d %-14s %s", m.Port, m.Service, m.Version)
		if m.Detail != "" {
			fmt.Fprintf(&b, "  %s", truncate(m.Detail, 60))
		}
	}
	return b.String()
}
