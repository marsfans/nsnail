package main

// 结构化输出（JSON / CSV）：把解析与探测结果以机器可读格式输出，
// 便于接入其它系统做批量分析与长期监控。
//
// 设计要点：
//   - 结果统一收集到 resultSet，各功能模块负责往里填字段
//   - JSON 输出为数组（每条记录一个对象），CSV 输出为带表头的行
//   - 默认仍是人类可读文本；加 -json / -csv 切换输出格式

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type outputConfig struct {
	format string // "text" / "json" / "csv"
}

var ocfg outputConfig

// resultRecord 是一条结构化结果记录。
type resultRecord struct {
	Domain   string            `json:"domain"`
	Type     string            `json:"type"`   // 记录类型：CNAME/A/AAAA/MX/NS/TXT
	Value    string            `json:"value"`  // 记录值（域名或 IP）
	Region   string            `json:"region"` // IP 归属地
	ASN      string            `json:"asn,omitempty"`
	ASNName  string            `json:"asn_name,omitempty"`
	PTR      string            `json:"ptr,omitempty"`
	Ping     *pingInfo         `json:"ping,omitempty"`
	TCPing   *tcpInfo          `json:"tcping,omitempty"`
	Ports    []string          `json:"open_ports,omitempty"`
	Services []serviceInfo     `json:"services,omitempty"`
	HTTP     *httpInfo         `json:"http,omitempty"`
	Trace    []hopInfo         `json:"trace,omitempty"`
	MTU      *mtuInfo          `json:"mtu,omitempty"`
	BW       *bwInfo           `json:"bandwidth,omitempty"`
	DNS      *dnsCompareInfo   `json:"dns_compare,omitempty"`
	SAN      []string          `json:"san,omitempty"`
	Extra    map[string]string `json:"extra,omitempty"`
}

type pingInfo struct {
	MinMs  float64 `json:"min_ms"`
	AvgMs  float64 `json:"avg_ms"`
	MaxMs  float64 `json:"max_ms"`
	Loss   float64 `json:"loss_pct"`
	Engine string  `json:"engine"`
}

type tcpInfo struct {
	Port    int     `json:"port"`
	Sent    int     `json:"sent"`
	Recv    int     `json:"recv"`
	Loss    float64 `json:"loss_pct"`
	AvgMs   float64 `json:"avg_ms"`
	MaxMs   float64 `json:"max_ms"`
	Success bool    `json:"success"`
}

type serviceInfo struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	Version string `json:"version,omitempty"`
	Detail  string `json:"detail,omitempty"`
}

type httpInfo struct {
	URL        string  `json:"url"`
	StatusCode int     `json:"status_code"`
	TotalMs    float64 `json:"total_ms"`
	TTFBms     float64 `json:"ttfb_ms"`
	TLSMs      float64 `json:"tls_ms"`
	Size       int     `json:"size_bytes"`
	Server     string  `json:"server,omitempty"`
}

type hopInfo struct {
	TTL    int     `json:"ttl"`
	IP     string  `json:"ip,omitempty"`
	Region string  `json:"region,omitempty"`
	ASN    string  `json:"asn,omitempty"`
	RTTms  float64 `json:"rtt_ms,omitempty"`
}

type mtuInfo struct {
	MTU     int `json:"mtu"`
	Payload int `json:"payload"`
}

type dnsCompareInfo struct {
	Consensus []string `json:"consensus_ips"`
	Partial   []string `json:"divergent_ips"`
	Fastest   string   `json:"fastest_server"`
}

// resultSet 收集本次运行的所有结构化结果。
type resultSet struct {
	Records []resultRecord
}

var results resultSet

// jsonlOut 是 jsonl 模式下专用的输出流（此时人类可读文本已被改道 stderr）。
var jsonlOut *os.File

// structuredOutput 判断当前输出格式是否需要收集/输出结构化记录。
func structuredOutput() bool {
	switch ocfg.format {
	case "json", "csv", "jsonl":
		return true
	}
	return false
}

// addRecord 追加一条记录；jsonl 模式下立即写出一行，实现流式输出。
func addRecord(r resultRecord) {
	if ocfg.format == "jsonl" {
		if jsonlOut == nil {
			jsonlOut = os.Stdout
		}
		enc := json.NewEncoder(jsonlOut)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(r)
		return
	}
	results.Records = append(results.Records, r)
}

// csvHeader CSV 表头。
var csvHeader = []string{
	"domain", "type", "value", "region", "asn", "asn_name", "ptr",
	"ping_avg_ms", "ping_loss_pct", "tcping_port", "tcping_loss_pct",
	"open_ports", "services", "http_status", "http_total_ms", "mtu",
	"bw_down_mbps", "bw_single_mbps", "bw_streams",
}

// writeJSON 以 JSON 数组输出全部记录。
func writeJSON() error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if len(results.Records) == 0 {
		_, err := fmt.Fprintln(os.Stdout, "[]")
		return err
	}
	return enc.Encode(results.Records)
}

// writeCSV 以 CSV 输出全部记录。
func writeCSV() error {
	w := csv.NewWriter(os.Stdout)
	defer w.Flush()
	if err := w.Write(csvHeader); err != nil {
		return err
	}
	for _, r := range results.Records {
		row := []string{
			r.Domain, r.Type, r.Value, r.Region, r.ASN, r.ASNName, r.PTR,
			"", "", "", "", "", "", "", "", "", "", "", "",
		}
		if r.Ping != nil {
			row[7] = fmt.Sprintf("%.1f", r.Ping.AvgMs)
			row[8] = fmt.Sprintf("%.0f", r.Ping.Loss)
		}
		if r.TCPing != nil {
			row[9] = strconv.Itoa(r.TCPing.Port)
			row[10] = fmt.Sprintf("%.0f", r.TCPing.Loss)
		}
		row[11] = strings.Join(r.Ports, ";")
		svcs := []string{}
		for _, s := range r.Services {
			svcs = append(svcs, fmt.Sprintf("%d:%s%s", s.Port, s.Service, versionSuffix(s.Version)))
		}
		row[12] = strings.Join(svcs, ";")
		if r.HTTP != nil {
			row[13] = strconv.Itoa(r.HTTP.StatusCode)
			row[14] = fmt.Sprintf("%.1f", r.HTTP.TotalMs)
		}
		if r.MTU != nil {
			row[15] = strconv.Itoa(r.MTU.MTU)
		}
		if r.BW != nil {
			row[16] = fmt.Sprintf("%.2f", r.BW.DownMbps)
			row[17] = fmt.Sprintf("%.2f", r.BW.SingleMbps)
			row[18] = strconv.Itoa(r.BW.Streams)
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	return nil
}

func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return "/" + v
}

// outputResults 按配置输出结构化结果（text / jsonl 模式由调用点流式处理）。
func outputResults() error {
	switch ocfg.format {
	case "json":
		return writeJSON()
	case "csv":
		return writeCSV()
	}
	return nil
}
