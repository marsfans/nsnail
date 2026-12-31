package main

import (
	"flag"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// goldenCompare 对比渲染结果与 testdata 中的 golden 文件；文件不存在时写入并提示。
func goldenCompare(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("缺少 golden 文件 %s（用 UPDATE_GOLDEN=1 go test 生成）: %v", path, err)
	}
	if got != string(want) {
		t.Errorf("golden 不匹配 %s\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

func sampleReportData() *reportData {
	return &reportData{
		Target:      "example.com",
		GeneratedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		CNAME:       []string{"cdn.example.net"},
		A:           []string{"93.184.216.34"},
		AAAA:        []string{"2606:2800:220:1:248:1893:25c8:1946"},
		IPs: []reportIP{
			{IP: "93.184.216.34", Region: "United States California Los Angeles Edgecast US",
				ASN: "AS15133", ASNName: "EDGECAST", PTR: "example.com", PingOK: true, PingAvg: 12.3, PingLoss: 0,
				TCPOK: true, TCPMs: 8.1, MTU: 1500},
			{IP: "2606:2800:220:1:248:1893:25c8:1946", Region: "United States US", TCPOK: false},
		},
		HTTP: &httpProbeResult{
			URL: "https://example.com", StatusCode: 200, TotalMs: 45.6, TTFBms: 40.1, TLSMs: 20.2, Server: "ECS",
		},
		CertSubject: "CN=example.com", CertIssuer: "CN=Example CA", CertExpire: "2026-06-01", CertDays: 150,
		Route:  "Route to 93.184.216.34 [United States US]:\n    出口网卡:  eth0",
		DNSSEC: "  DNSSEC (223.5.5.5:53):\tNOERROR  AD=true  DO=true  RRSIG=1",
		Findings: []string{
			"IPv6 地址 2606:2800:220:1:248:1893:25c8:1946 的 TCP/443 不可达（当前环境可能无 IPv6 出口）",
		},
	}
}

func TestRenderReportMarkdownGolden(t *testing.T) {
	goldenCompare(t, "report.md.golden", renderReportMarkdown(sampleReportData()))
}

func TestRenderReportHTMLGolden(t *testing.T) {
	goldenCompare(t, "report.html.golden", renderReportHTML(sampleReportData()))
}

func TestRenderBatchTableGolden(t *testing.T) {
	rows := []batchRow{
		{Target: "example.com", IPs: []string{"93.184.216.34"}, Region: "US", PingAvgMs: 12.3, TCPPort: 443, TCPOK: true, TCPMs: 8.1, CertDays: 150, Status: "OK"},
		{Target: "1.1.1.1", IPs: []string{"1.1.1.1"}, TCPPort: 443, TCPOK: true, TCPMs: 2.0, HTTPStat: 404, HTTPMs: 30, Status: "WARN"},
		{Target: "bad.invalid", Status: "FAIL", Err: "DNS 解析失败"},
	}
	goldenCompare(t, "batch.txt.golden", renderBatchTable(rows))
}

func sampleNetStatData() *netStatData {
	return &netStatData{
		Desc:        "CIDR 114.114.114.0/24",
		GeneratedAt: "2026-01-02 03:04:05",
		Total:       254,
		Unknown:     0,
		Countries: []geoItem{
			{Key: "中国", Count: 254},
		},
		Provinces: []geoItem{
			{Key: "江苏省/南京市", Count: 200},
			{Key: "广东省/广州市", Count: 54},
		},
		Operators: []geoItem{
			{Key: "电信", Count: 200},
			{Key: "联通", Count: 54},
		},
		Feature: "跨 2 个运营商，典型 ISP 骨干网段",
	}
}

func TestRenderNetStatTextGolden(t *testing.T) {
	goldenCompare(t, "netstat.txt.golden", renderNetStatText(sampleNetStatData()))
}

func TestRenderNetStatHTMLGolden(t *testing.T) {
	goldenCompare(t, "netstat.html.golden", renderNetStatHTML(sampleNetStatData()))
}

func TestRenderTUISmoke(t *testing.T) {
	stats := make([]*mtrStat, 3)
	for i := range stats {
		stats[i] = &mtrStat{min: math.MaxFloat64, seen: map[string]int{}}
	}
	stats[0].sent, stats[0].recv, stats[0].sum, stats[0].sumsq = 3, 3, 3.0, 3.1
	stats[0].min, stats[0].max = 0.9, 1.1
	stats[0].seen["192.168.1.1"] = 3
	out := renderTUI(stats, 2, 1, "8.8.8.8", 3*time.Second)
	for _, want := range []string{"实时路由面板", "8.8.8.8", "Hop", "192.168.1.1"} {
		if !strings.Contains(out, want) {
			t.Errorf("TUI 输出缺少 %q", want)
		}
	}
}

func TestBGPHelpers(t *testing.T) {
	cases := map[string]string{
		"8.8.8.8":        "8.8.8.8",
		"AS15169":        "AS15169",
		"as15169":        "AS15169",
		"15169":          "AS15169",
		"1.1.1.0/24":     "1.1.1.0/24",
		"AS8.8.8.8":      "AS8.8.8.8", // 非法 ASN 不误判为纯数字
		"2001:4860::/32": "2001:4860::/32",
	}
	for in, want := range cases {
		if got := bgpResource(in); got != want {
			t.Errorf("bgpResource(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := parseASNNumber("8.8.8.8"); err == nil {
		t.Error("8.8.8.8 不应被识别为 ASN")
	}
	if n, err := parseASNNumber("15169"); err != nil || n != 15169 {
		t.Errorf("parseASNNumber(15169) = %d, %v", n, err)
	}
}

func TestSplitRegion(t *testing.T) {
	rp := splitRegion("中国 江苏省 南京市 电信 CN")
	if rp.Country != "中国" || rp.Province != "江苏省" || rp.City != "南京市" || rp.Operator != "电信" || rp.Code != "CN" {
		t.Errorf("splitRegion 解析错误: %+v", rp)
	}
	rp2 := splitRegion("Reserved Reserved Reserved")
	if rp2.Code != "" {
		t.Errorf("非国家代码不应识别为 Code: %+v", rp2)
	}
}

func TestApplyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.json")
	cfg := `{"ping": true, "ping-count": 7, "t": ["A","MX"], "s": "8.8.8.8"}`
	if err := os.WriteFile(path, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	ping := fs.Bool("ping", false, "")
	count := fs.Int("ping-count", 3, "")
	types := fs.String("t", "A,AAAA", "")
	server := fs.String("s", "223.5.5.5", "")
	if err := applyConfig(path, fs); err != nil {
		t.Fatalf("applyConfig 失败: %v", err)
	}
	if !*ping || *count != 7 || *types != "A,MX" || *server != "8.8.8.8" {
		t.Errorf("配置未正确应用: ping=%v count=%d t=%s s=%s", *ping, *count, *types, *server)
	}
}

func TestNormalizeHTTPURL(t *testing.T) {
	cases := map[string]string{
		"example.com":        "https://example.com",
		"example.com:8080":   "http://example.com:8080",
		"http://example.com": "http://example.com",
		"https://a/b":        "https://a/b",
	}
	for in, want := range cases {
		if got := normalizeHTTPURL(in); got != want {
			t.Errorf("normalizeHTTPURL(%q) = %q, want %q", in, got, want)
		}
	}
}
