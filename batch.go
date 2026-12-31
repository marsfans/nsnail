package main

// 批量探测与定时巡检：
// -batch <file>  并发探测目标列表（每行一个域名/IP，# 开头为注释），输出汇总表/JSON/CSV；
// -watch         按固定间隔循环巡检，对延迟、丢包、证书剩余天数做阈值告警，适合放进 cron/监控。

import (
	"bufio"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"
)

type batchConfig struct {
	file        string
	concurrency int
	ping        bool
	http        bool
}

var bcfg batchConfig

type watchConfig struct {
	enabled          bool
	interval         time.Duration
	count            int
	lossThreshold    float64
	latencyThreshold float64
	certDays         int
}

var wcfg watchConfig

// batchRow 是单个目标的批量探测结果。
type batchRow struct {
	Target    string   `json:"target"`
	IPs       []string `json:"ips,omitempty"`
	Region    string   `json:"region,omitempty"`
	PingAvgMs float64  `json:"ping_avg_ms,omitempty"`
	PingLoss  float64  `json:"ping_loss_pct,omitempty"`
	TCPPort   int      `json:"tcp_port,omitempty"`
	TCPMs     float64  `json:"tcp_ms,omitempty"`
	TCPOK     bool     `json:"tcp_ok,omitempty"`
	HTTPStat  int      `json:"http_status,omitempty"`
	HTTPMs    float64  `json:"http_ms,omitempty"`
	CertDays  int      `json:"cert_days,omitempty"`
	CertErr   string   `json:"cert_err,omitempty"`
	Status    string   `json:"status"`
	Err       string   `json:"error,omitempty"`
}

// tcpPingOnce 做一次 TCP 连接测试，返回是否成功与延迟（毫秒）。
func tcpPingOnce(host string, port int, timeout time.Duration) (bool, float64) {
	start := time.Now()
	conn, err := dialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false, 0
	}
	conn.Close()
	return true, ms(time.Since(start))
}

// certDaysLeft 连接目标 443（或指定端口）获取证书剩余天数。
func certDaysLeft(host string, port int, timeout time.Duration, insecure bool) (int, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	dialer := &net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure,
	})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return 0, fmt.Errorf("未获取到证书")
	}
	return int(time.Until(state.PeerCertificates[0].NotAfter).Hours() / 24), nil
}

// probeTargetLight 对一个目标做轻量体检（DNS + TCP + 可选 ping / HTTP / 证书）。
func probeTargetLight(target string) batchRow {
	row := batchRow{Target: target, Status: "OK"}
	var ips []string
	if net.ParseIP(target) != nil {
		ips = []string{target}
	} else {
		ips = resolveA(target)
	}
	if len(ips) == 0 {
		row.Status = "FAIL"
		row.Err = "DNS 解析失败"
		return row
	}
	row.IPs = ips
	row.Region = region(ips[0])

	// TCP 端口探测（默认用 -tcping-port）
	row.TCPPort = tcpcfg.port
	if ok, rtt := tcpPingOnce(ips[0], row.TCPPort, tcpcfg.timeout); ok {
		row.TCPOK = true
		row.TCPMs = rtt
	} else if row.Status == "OK" {
		row.Status = "WARN"
	}

	if bcfg.ping {
		if r, err := pingIP(ips[0]); err == nil {
			row.PingAvgMs = ms(r.Avg)
			row.PingLoss = r.Loss
			if r.Loss >= 100 {
				row.Status = "FAIL"
			} else if r.Loss > 0 && row.Status == "OK" {
				row.Status = "WARN"
			}
		}
	}

	if bcfg.http {
		res := probeHTTP("https://" + target)
		if res.Err != "" {
			res = probeHTTP("http://" + target)
		}
		if res.Err != "" {
			if row.Status == "OK" {
				row.Status = "WARN"
			}
		} else {
			row.HTTPStat = res.StatusCode
			row.HTTPMs = res.TotalMs
			if res.StatusCode >= 400 {
				row.Status = "WARN"
			}
		}
	}

	// 证书检查：域名且 443 可连时执行
	if net.ParseIP(target) == nil {
		days, err := certDaysLeft(target, 443, certcfg.timeout, true)
		if err != nil {
			row.CertErr = err.Error()
		} else {
			row.CertDays = days
			if days < 0 {
				row.Status = "FAIL"
			} else if days < 30 && row.Status == "OK" {
				row.Status = "WARN"
			}
		}
	}
	if !row.TCPOK && row.PingLoss == 0 && row.HTTPStat == 0 {
		row.Status = "FAIL"
		row.Err = fmt.Sprintf("TCP/%d 不可达", row.TCPPort)
	}
	return row
}

// readTargets 读取目标文件（每行一个，支持 # 注释与空行）。
func readTargets(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// runBatch 读取目标文件并执行批量探测。
func runBatch(path string) error {
	targets, err := readTargets(path)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		return fmt.Errorf("目标文件为空: %s", path)
	}
	return runBatchTargets(targets)
}

// runBatchTargets 并发探测目标列表并按格式输出汇总。
func runBatchTargets(targets []string) error {
	conc := max(1, bcfg.concurrency)
	rows := make([]batchRow, len(targets))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, target string) {
			defer wg.Done()
			defer func() { <-sem }()
			rows[idx] = probeTargetLight(target)
		}(i, t)
	}
	wg.Wait()

	switch ocfg.format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rows)
	case "jsonl":
		out := jsonlOut
		if out == nil {
			out = os.Stdout
		}
		for _, r := range rows {
			_ = json.NewEncoder(out).Encode(r)
		}
		return nil
	case "csv":
		w := csv.NewWriter(os.Stdout)
		defer w.Flush()
		_ = w.Write([]string{"target", "ips", "region", "ping_avg_ms", "ping_loss_pct",
			"tcp_port", "tcp_ok", "tcp_ms", "http_status", "http_ms", "cert_days", "status", "error"})
		for _, r := range rows {
			_ = w.Write([]string{
				r.Target, strings.Join(r.IPs, ";"), r.Region,
				fmtFloat(r.PingAvgMs), fmtFloat(r.PingLoss),
				fmtInt(r.TCPPort), fmtBool(r.TCPOK), fmtFloat(r.TCPMs),
				fmtInt(r.HTTPStat), fmtFloat(r.HTTPMs), fmtInt(r.CertDays),
				r.Status, r.Err,
			})
		}
		return nil
	}

	// 文本表格
	var b strings.Builder
	b.WriteString(renderBatchTable(rows))
	fmt.Print(b.String())
	return nil
}

func fmtFloat(v float64) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("%.1f", v)
}

func fmtInt(v int) string {
	if v == 0 {
		return ""
	}
	return fmt.Sprintf("%d", v)
}

func fmtBool(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

// renderBatchTable 渲染批量结果表格（纯函数，便于测试）。
func renderBatchTable(rows []batchRow) string {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "TARGET\tIP\tPING\tTCP\tHTTP\tCERT\tSTATUS")
	ok, warn, fail := 0, 0, 0
	for _, r := range rows {
		ip := ""
		if len(r.IPs) > 0 {
			ip = r.IPs[0]
		}
		ping := "-"
		if r.PingAvgMs > 0 || r.PingLoss > 0 {
			ping = fmt.Sprintf("%.1fms/%.0f%%", r.PingAvgMs, r.PingLoss)
		}
		tcp := "-"
		if r.TCPPort > 0 {
			if r.TCPOK {
				tcp = fmt.Sprintf("%d/%.1fms", r.TCPPort, r.TCPMs)
			} else {
				tcp = fmt.Sprintf("%d/失败", r.TCPPort)
			}
		}
		httpStr := "-"
		if r.HTTPStat > 0 {
			httpStr = fmt.Sprintf("%d/%.0fms", r.HTTPStat, r.HTTPMs)
		}
		cert := "-"
		if r.CertDays != 0 {
			cert = fmt.Sprintf("%dd", r.CertDays)
		} else if r.CertErr != "" {
			cert = "失败"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.Target, ip, ping, tcp, httpStr, cert, r.Status)
		switch r.Status {
		case "OK":
			ok++
		case "WARN":
			warn++
		default:
			fail++
		}
	}
	_ = tw.Flush()
	fmt.Fprintf(&b, "\n汇总: 共 %d 个目标, OK=%d, WARN=%d, FAIL=%d\n", len(rows), ok, warn, fail)
	return b.String()
}

// watchRow 是一轮巡检中单个目标的告警信息。
type watchRow struct {
	Time     string   `json:"time"`
	Target   string   `json:"target"`
	IP       string   `json:"ip,omitempty"`
	PingMs   float64  `json:"ping_ms,omitempty"`
	Loss     float64  `json:"loss_pct,omitempty"`
	TCPMs    float64  `json:"tcp_ms,omitempty"`
	TCPOK    bool     `json:"tcp_ok,omitempty"`
	CertDays int      `json:"cert_days,omitempty"`
	Status   string   `json:"status"`
	Alerts   []string `json:"alerts,omitempty"`
}

// evaluateWatch 根据阈值判断一行巡检结果的状态与告警。
func evaluateWatch(r batchRow, now time.Time) watchRow {
	wr := watchRow{
		Time: now.Format("2006-01-02 15:04:05"), Target: r.Target,
		PingMs: r.PingAvgMs, Loss: r.PingLoss, TCPMs: r.TCPMs, TCPOK: r.TCPOK,
		CertDays: r.CertDays, Status: "OK",
	}
	if len(r.IPs) > 0 {
		wr.IP = r.IPs[0]
	}
	if r.Status == "FAIL" {
		wr.Status = "FAIL"
		wr.Alerts = append(wr.Alerts, "目标不可达: "+r.Err)
	}
	if r.PingLoss >= wcfg.lossThreshold && r.PingLoss > 0 {
		wr.Status = "ALERT"
		wr.Alerts = append(wr.Alerts, fmt.Sprintf("丢包 %.0f%% >= 阈值 %.0f%%", r.PingLoss, wcfg.lossThreshold))
	}
	if r.PingAvgMs > wcfg.latencyThreshold && wcfg.latencyThreshold > 0 {
		wr.Status = "ALERT"
		wr.Alerts = append(wr.Alerts, fmt.Sprintf("延迟 %.1fms > 阈值 %.1fms", r.PingAvgMs, wcfg.latencyThreshold))
	}
	if r.CertDays != 0 && r.CertDays < wcfg.certDays {
		wr.Status = "ALERT"
		wr.Alerts = append(wr.Alerts, fmt.Sprintf("证书剩余 %d 天 < 阈值 %d 天", r.CertDays, wcfg.certDays))
	}
	return wr
}

// runWatch 循环巡检目标列表，直到达到次数或被 Ctrl+C 终止。
func runWatch(targets []string) {
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "-watch 需要目标（位置参数或 -batch 文件）")
		return
	}
	bcfg.ping = true // 巡检必须采集延迟/丢包才能做阈值告警
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)

	round := 0
	for {
		round++
		now := time.Now()
		var rows []watchRow
		for _, t := range targets {
			row := probeTargetLight(t)
			rows = append(rows, evaluateWatch(row, now))
		}
		if ocfg.format == "jsonl" {
			out := jsonlOut
			if out == nil {
				out = os.Stdout
			}
			enc := json.NewEncoder(out)
			for _, r := range rows {
				_ = enc.Encode(r)
			}
		} else {
			for _, r := range rows {
				line := fmt.Sprintf("[%s] %-24s ip=%-15s ping=%s tcp=%s cert=%s %s",
					r.Time, r.Target, r.IP, optFloat(r.PingMs, "ms"), tcpBrief(r.TCPOK, r.TCPMs), certBrief(r.CertDays), r.Status)
				if len(r.Alerts) > 0 {
					line += "  ALERT: " + strings.Join(r.Alerts, "; ")
				}
				fmt.Println(line)
			}
		}
		if wcfg.count > 0 && round >= wcfg.count {
			return
		}
		select {
		case <-stop:
			return
		case <-time.After(wcfg.interval):
		}
	}
}

func optFloat(v float64, unit string) string {
	if v == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f%s", v, unit)
}

func tcpBrief(ok bool, rtt float64) string {
	if !ok {
		return "fail"
	}
	return fmt.Sprintf("%.1fms", rtt)
}

func certBrief(days int) string {
	if days == 0 {
		return "-"
	}
	return fmt.Sprintf("%dd", days)
}

// sortedKeys 返回 map 的有序键（测试与稳定输出用）。
func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
