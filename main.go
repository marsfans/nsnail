// nsnali: nslookup + nali 合体工具
//
// 用法:
//
//	nsnali [-s 223.5.5.5] [-t A,AAAA,CNAME,MX,NS,TXT] 域名...   // 解析并标注 IP 归属地
//	nsnali -ping www.baidu.com                                    // 解析后对每个 IP 做 ICMP 探测
//	nsnali -trace www.baidu.com                                   // 路由跟踪，每跳带归属地
//	nsnali -mtr 8.8.8.8                                           // 持续路由探测（Ctrl+C 停止）
//	nsnali -tcping -tcping-port 443 www.baidu.com                 // TCP 端口测延迟丢包
//	nsnali -ptr 8.8.8.8                                           // IP 反查域名
//	nsnali -asn 8.8.8.8                                           // ASN/运营商查询
//	nsnali -whois github.com                                      // WHOIS 注册信息
//	nsnali -cert www.baidu.com                                    // HTTPS 证书检查
//	nsnali -scan -scan-ports 22,80,443 1.1.1.1                     // 端口扫描（单 IP）
//	nsnali -scan -scan-ports 80,443 192.168.1.0/24                 // CIDR 段扫描
//	nsnali -scan AS15169                                          // ASN 扫描（AS→网段→代表主机）
//	nsnali -http www.baidu.com                                    // HTTP/HTTPS 探测（状态码/耗时/TLS）
//	nsnali -san -san-resolve www.baidu.com                        // 证书 SAN 反查关联域名
//	nsnali -dns-compare www.baidu.com                             // 多 DNS 服务器对比
//	nsnali -asnpath 8.8.8.8                                      // ASN 路径分析（跨境/跨运营商）
//	nsnali -netstat 114.114.114.0/24                            // IP 段归属地分布统计
//	nsnali -fingerprint -fingerprint-ports 22,80,443 1.1.1.1    // 服务指纹识别
//	nsnali -mtu 223.5.5.5                                       // 路径 MTU 探测
//	nsnali -trace6 www.baidu.com                                // IPv6 路由跟踪
//	nsnali -udp -udp-port 53 223.5.5.5                          // UDP 连通性/延迟探测
//	nsnali -quic 1.1.1.1                                        // QUIC/HTTP3 (UDP/443) 探测
//	nsnali -paris 8.8.8.8                                       // 多路径路由跟踪（ECMP）
//	nsnali -bw www.baidu.com                                    // TCP/HTTP 吞吐测速（单流+多流）
//	nsnali -doh -dot -dnssec github.com                         // 加密 DNS 与 DNSSEC 验证
//	nsnali -route 223.5.5.5                                     // 本机路由表/出口网卡
//	nsnali -iface eth0 -ping 223.5.5.5                          // 绑定出口网卡探测
//	nsnali -rdap github.com                                     // RDAP 注册信息（WHOIS 替代）
//	nsnali -report -report-html -report-out report.html www.baidu.com // 一键体检报告（Markdown/HTML）
//	nsnali -batch targets.txt -batch-concurrency 8              // 批量并发探测
//	nsnali -watch -watch-interval 30s -watch-loss 20 223.5.5.5  // 定时巡检与阈值告警
//	nsnali -config config.json -report www.baidu.com            // 从 JSON 配置文件读取参数
//	nsnali -tlsfp www.baidu.com                                 // TLS 版本/套件/ALPN 能力矩阵
//	nsnali -bgp 8.8.8.8                                         // BGP 路由与可见性（RIPEstat）
//	nsnali -geocheck 8.8.8.8                                    // 多源归属地交叉校验
//	nsnali -tui 8.8.8.8                                         // 实时路由面板（类 mtr TUI）
//	nsnali -netstat -netstat-html net.html 114.114.114.0/24     // 网段分布可视化
//	nsnali -output json -t A www.baidu.com                      // 结构化输出（json/csv/jsonl）
//	nsnali -version                                             // 显示版本号
//	dig www.qq.com | nsnali                                       // nali 模式：给文本里的 IP 加注释
//	nsnali 8.8.8.8 240e::1                                        // 参数是 IP 时直接查归属地
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/lionsoul2014/ip2region/binding/golang/service"
	"github.com/miekg/dns"
)

var ip2r *service.Ip2Region

// region 查询归属地，去掉 ip2region 结果里的 "0" 和空字段
func region(ip string) string {
	if ip2r == nil {
		return "未加载IP库"
	}
	r, err := ip2r.Search(ip)
	if err != nil || r == "" {
		return "未知"
	}
	var parts []string
	for _, p := range strings.Split(r, "|") {
		if p != "" && p != "0" {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return "未知"
	}
	return strings.Join(parts, " ")
}

// appendDiagnostics 把 UDP / QUIC / 多路径 / 吞吐测速结果追加到 line 后返回。
func appendDiagnostics(line, ip string) (string, *bwInfo) {
	if ucfg.enabled {
		line += "\n" + udpProbe(ip)
	}
	if qcfg.enabled {
		line += "\n" + quicProbe(ip)
	}
	if parcfg.enabled {
		line = appendParis(line, ip)
	}
	if bwcfg.enabled {
		out, bi := bwProbe(ip)
		line += "\n" + out
		return line, bi
	}
	return line, nil
}

func lookup(c *dns.Client, domain, server string, types []uint16) {
	fmt.Printf("Name:\t%s\n", domain)
	seen := map[string]bool{}
	for _, qt := range types {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(domain), qt)
		m.RecursionDesired = true

		r, _, err := c.Exchange(m, server)
		if err == nil && r.Truncated { // 被截断时改用 TCP 重试
			tc := &dns.Client{Net: "tcp", Timeout: c.Timeout}
			r, _, err = tc.Exchange(m, server)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "** %s 查询失败: %v\n", dns.TypeToString[qt], err)
			continue
		}
		if r.Rcode != dns.RcodeSuccess {
			fmt.Printf("** %s: %s\n", dns.TypeToString[qt], dns.RcodeToString[r.Rcode])
			continue
		}
		for _, rr := range r.Answer {
			var line string
			rec := resultRecord{Domain: domain}
			switch v := rr.(type) {
			case *dns.CNAME:
				target := strings.TrimSuffix(v.Target, ".")
				line = fmt.Sprintf("CNAME:\t%s", target)
				rec.Type = "CNAME"
				rec.Value = target
			case *dns.A:
				ip := v.A.String()
				line = fmt.Sprintf("Address: %s\t[%s]", ip, region(ip))
				rec.Type = "A"
				rec.Value = ip
				rec.Region = region(ip)
				if asnEnabled {
					line = appendASN(line, ip)
				}
				if ptrEnabled {
					line = appendPTR(line, ip)
				}
				if pcfg.enabled {
					line = appendPing(line, ip)
				}
				if tcfg.enabled {
					line = appendTrace(line, ip)
				}
				if apcfg.enabled {
					line = appendASNPath(line, ip)
				}
				if tcpcfg.enabled {
					line = appendTCPing(line, ip)
				}
				if hcfg.enabled {
					line = appendHTTP(line, domain)
				}
				if fpcfg.enabled {
					if ports, err := parsePorts(fpcfg.ports); err == nil {
						line = appendFingerprint(line, ip, ports)
						for _, m := range fingerprintPorts(ip, ports) {
							rec.Services = append(rec.Services, serviceInfo{
								Port: m.Port, Service: m.Service, Version: m.Version, Detail: m.Detail,
							})
						}
					}
				}
				if asnEnabled {
					if info := lookupASN(ip); info != nil {
						rec.ASN = "AS" + strings.TrimPrefix(info.AS, "AS")
						rec.ASNName = info.Name
					}
				}
				if ptrEnabled {
					rec.PTR = reversePTR(ip)
				}
				if pcfg.enabled {
					if r, err := pingIP(ip); err == nil {
						rec.Ping = &pingInfo{
							MinMs: ms(r.Min), AvgMs: ms(r.Avg), MaxMs: ms(r.Max),
							Loss: r.Loss, Engine: r.Via,
						}
					}
				}
				if mtucfg.enabled {
					if res := probeMTU(ip); res.Err == "" {
						rec.MTU = &mtuInfo{MTU: res.Final, Payload: res.Payload}
					}
				}
				var bwResult *bwInfo
				line, bwResult = appendDiagnostics(line, ip)
				rec.BW = bwResult
			case *dns.AAAA:
				ip := v.AAAA.String()
				line = fmt.Sprintf("Address: %s\t[%s]", ip, region(ip))
				rec.Type = "AAAA"
				rec.Value = ip
				rec.Region = region(ip)
				if asnEnabled {
					line = appendASN(line, ip)
				}
				if ptrEnabled {
					line = appendPTR(line, ip)
				}
				if pcfg.enabled {
					line = appendPing(line, ip)
				}
				if tcfg.enabled {
					line = appendTrace(line, ip)
				}
				if apcfg.enabled {
					line = appendASNPath(line, ip)
				}
				if tcpcfg.enabled {
					line = appendTCPing(line, ip)
				}
				if trace6Enabled {
					line = appendTraceV6(line, ip)
				}
			case *dns.MX:
				line = fmt.Sprintf("MX:\t%d %s", v.Preference, strings.TrimSuffix(v.Mx, "."))
				rec.Type = "MX"
				rec.Value = strings.TrimSuffix(v.Mx, ".")
			case *dns.NS:
				line = fmt.Sprintf("NS:\t%s", strings.TrimSuffix(v.Ns, "."))
				rec.Type = "NS"
				rec.Value = strings.TrimSuffix(v.Ns, ".")
			case *dns.TXT:
				line = fmt.Sprintf("TXT:\t%q", strings.Join(v.Txt, ""))
				rec.Type = "TXT"
				rec.Value = strings.Join(v.Txt, "")
			default:
				line = rr.String()
				rec.Type = "OTHER"
				rec.Value = rr.String()
			}
			if !seen[line] {
				seen[line] = true
				fmt.Println(line)
			}
			if structuredOutput() {
				addRecord(rec)
			}
		}
	}
	// SAN 反查、多 DNS 对比、加密 DNS/DNSSEC 针对域名本身，各执行一次
	if sancfg.enabled {
		fmt.Println(sanScan(domain))
	}
	if dcmp.enabled {
		fmt.Println(dnsCompare(domain))
	}
	if sdnscfg.doh || sdnscfg.dot || sdnscfg.dnssec {
		fmt.Println(secureDNSProbe(domain))
	}
}

// splitAndTrim 按逗号分割并去除空白项。
func splitAndTrim(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// nali 模式：在文本中每个合法 IP 后面追加归属地
var ipRe = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}`)

func annotate(s string) string {
	return ipRe.ReplaceAllStringFunc(s, func(ip string) string {
		if net.ParseIP(ip) == nil {
			return ip
		}
		return fmt.Sprintf("%s [%s]", ip, region(ip))
	})
}

func naliMode() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		fmt.Println(annotate(sc.Text()))
	}
}

// IP 库下载源：优先 jsDelivr CDN 各节点，最后回退 GitHub 原始地址。
// 注：jsDelivr 对 GitHub 文件有 20MB 上限，v6 库（约 37MB）会被拒绝，自动走回退。
var mirrors = []string{
	"https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/",
	"https://fastly.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/",
	"https://gcore.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/",
	"https://testingcf.jsdelivr.net/gh/lionsoul2014/ip2region@master/data/",
	"https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/",
}

// selfMirror 自建镜像（如你的 Caddy 文件服务器），排在最前面。
// 三种设置方式，优先级从高到低：-mirror 参数 > NSNALI_MIRROR 环境变量 > 编译时注入：
//
//	go build -ldflags "-X main.selfMirror=https://files.example.com/nsnali/" .
var selfMirror = ""

// version 版本号，默认与最近一次发布一致；Release 构建通过
// -ldflags "-X main.version=${VERSION}" 注入 tag 名。
var version = "1.3.1"

func mirrorList(flagVal string) []string {
	m := flagVal
	if m == "" {
		m = os.Getenv("NSNALI_MIRROR")
	}
	if m == "" {
		m = selfMirror
	}
	if m == "" {
		return mirrors
	}
	if !strings.HasSuffix(m, "/") {
		m += "/"
	}
	return append([]string{m}, mirrors...)
}

// dataDir 返回 IP 库存放目录：~/.cache/nsnali（Windows 为 %LocalAppData%\nsnali）
func dataDir() string {
	if d, err := os.UserCacheDir(); err == nil {
		return filepath.Join(d, "nsnali")
	}
	return "."
}

// findDB 依次在可执行文件目录、当前目录、缓存目录查找 xdb，都没有则返回缓存目录路径
func findDB(name string) string {
	var dirs []string
	if exe, err := os.Executable(); err == nil {
		dirs = append(dirs, filepath.Dir(exe))
	}
	dirs = append(dirs, ".", dataDir())
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Size() > 0 {
			return p
		}
	}
	return filepath.Join(dataDir(), name)
}

// download 按镜像顺序下载到 dst，先写临时文件，完整后再改名
func download(name, dst string, srcs []string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Minute}
	var lastErr error
	skipJSD := false
	for _, base := range srcs {
		isJSD := strings.Contains(base, "jsdelivr.net")
		if isJSD && skipJSD {
			continue
		}
		url := base + name
		fmt.Fprintf(os.Stderr, "下载 %s ... ", url)
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			fmt.Fprintln(os.Stderr, "失败:", err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			if isJSD && resp.StatusCode == http.StatusForbidden {
				skipJSD = true // 超过 jsDelivr 20MB 限制，其他节点同样会拒绝
			}
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			fmt.Fprintln(os.Stderr, "失败:", lastErr)
			continue
		}
		tmp := dst + ".part"
		f, err := os.Create(tmp)
		if err != nil {
			resp.Body.Close()
			return err
		}
		n, err := io.Copy(f, resp.Body)
		resp.Body.Close()
		f.Close()
		if err != nil || (resp.ContentLength > 0 && n != resp.ContentLength) {
			os.Remove(tmp)
			lastErr = fmt.Errorf("下载不完整: %v", err)
			fmt.Fprintln(os.Stderr, "失败:", lastErr)
			continue
		}
		if err := os.Rename(tmp, dst); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "完成 (%.1f MB)\n", float64(n)/1024/1024)
		return nil
	}
	return fmt.Errorf("所有下载源均失败: %v", lastErr)
}

// ensureDB 文件不存在（或要求更新）时自动下载
func ensureDB(path, name string, update bool, srcs []string) {
	if !update {
		if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
			return
		}
	}
	if err := download(name, path, srcs); err != nil {
		fmt.Fprintf(os.Stderr, "%s 下载失败: %v\n", name, err)
	}
}

func parseTypes(s string) []uint16 {
	var out []uint16
	for _, t := range strings.Split(strings.ToUpper(s), ",") {
		if qt, ok := dns.StringToType[strings.TrimSpace(t)]; ok {
			out = append(out, qt)
		} else {
			fmt.Fprintf(os.Stderr, "忽略未知记录类型: %s\n", t)
		}
	}
	return out
}

func loadIP2Region(v4, v6 string) {
	v4cfg, err := service.NewV4Config(service.BufferCache, v4, 1)
	if err != nil {
		fmt.Fprintln(os.Stderr, "加载 IPv4 库失败:", err)
		return
	}
	var v6cfg *service.Config
	if v6 != "" {
		v6cfg, err = service.NewV6Config(service.BufferCache, v6, 1)
	}
	if v6 != "" && err != nil {
		fmt.Fprintln(os.Stderr, "加载 IPv6 库失败（仅 IPv4 可用）:", err)
		v6cfg = nil
	}
	ip2r, err = service.NewIp2Region(v4cfg, v6cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "初始化 ip2region 失败:", err)
		ip2r = nil
	}
}

func main() {
	server := flag.String("s", "223.5.5.5", "DNS 服务器，可带端口，如 8.8.8.8:53")
	qtypes := flag.String("t", "A,AAAA", "查询的记录类型，逗号分隔")
	timeout := flag.Duration("timeout", 3*time.Second, "查询超时")
	v4db := flag.String("v4", findDB("ip2region_v4.xdb"), "IPv4 xdb 路径（不存在则自动下载）")
	v6db := flag.String("v6", findDB("ip2region_v6.xdb"), "IPv6 xdb 路径（不存在则自动下载）")
	update := flag.Bool("update", false, "重新下载 IP 库后退出")
	noV6 := flag.Bool("no-v6", false, "不使用 IPv6 库（省去约 37MB 下载）")
	mirror := flag.String("mirror", "", "自建 IP 库下载地址（目录 URL），优先于 jsDelivr")
	doPing := flag.Bool("ping", false, "对解析出的 IP 执行 ICMP 探测并显示延迟/丢包")
	pingCount := flag.Int("ping-count", 3, "每个 IP 的 ping 次数")
	pingTimeout := flag.Duration("ping-timeout", 3*time.Second, "单次 ping 的超时")
	doTrace := flag.Bool("trace", false, "路由跟踪（TTL 递增），每跳标注归属地，需 root/CAP_NET_RAW")
	traceHop := flag.Int("trace-hop", 20, "trace 最大跳数")
	traceTimeout := flag.Duration("trace-timeout", 1*time.Second, "trace 每跳等待超时")
	doMTR := flag.Bool("mtr", false, "持续路由探测，累积每跳丢包/延迟统计，Ctrl+C 停止")
	mtrHop := flag.Int("mtr-hop", 20, "mtr 最大跳数")
	mtrCount := flag.Int("mtr-count", 3, "mtr 每跳每轮发包数")
	mtrRounds := flag.Int("mtr-rounds", 0, "mtr 轮数，0 表示持续到 Ctrl+C")
	mtrTimeout := flag.Duration("mtr-timeout", time.Second, "mtr 每跳等待超时")
	doTCPing := flag.Bool("tcping", false, "用 TCP 连接测延迟/丢包（ICMP 被禁时可用）")
	tcpPort := flag.Int("tcping-port", 80, "tcping 目标端口")
	tcpCount := flag.Int("tcping-count", 4, "tcping 连接次数")
	tcpTimeout := flag.Duration("tcping-timeout", 2*time.Second, "tcping 单次连接超时")
	doPTR := flag.Bool("ptr", false, "对 IP 反查 PTR 域名")
	doASN := flag.Bool("asn", false, "查询 IP 的 ASN/运营商信息（Team Cymru DNS）")
	doWHOIS := flag.Bool("whois", false, "WHOIS 查询域名/IP 注册信息")
	flag.BoolVar(&whoisFull, "whois-full", false, "WHOIS 显示原始全文")
	doCert := flag.Bool("cert", false, "检查 HTTPS 证书（颁发者/有效期/TLS 版本）")
	certPort := flag.Int("cert-port", 443, "证书检查端口")
	certTimeout := flag.Duration("cert-timeout", 3*time.Second, "证书检查超时")
	certInsecure := flag.Bool("cert-insecure", false, "证书检查跳过校验")
	doScan := flag.Bool("scan", false, "端口扫描（目标支持 IP/CIDR/范围/ASN）")
	scanPorts := flag.String("scan-ports", "21,22,23,25,53,80,110,143,443,445,993,995,1433,3306,3389,8080,8443", "扫描端口，逗号/范围")
	scanConcurrency := flag.Int("scan-concurrency", 100, "扫描并发数")
	scanTimeout := flag.Duration("scan-timeout", 800*time.Millisecond, "扫描单连接超时")
	scanMaxHosts := flag.Int("scan-max-hosts", 256, "CIDR/ASN 最多展开主机数")
	doHTTP := flag.Bool("http", false, "HTTP/HTTPS 探测（状态码/耗时/TLS 握手/重定向）")
	httpMethod := flag.String("http-method", "GET", "HTTP 探测方法")
	httpTimeout := flag.Duration("http-timeout", 10*time.Second, "HTTP 探测超时")
	httpInsecure := flag.Bool("http-insecure", false, "HTTP 探测跳过 TLS 校验")
	doSAN := flag.Bool("san", false, "证书 SAN 反查（列出证书关联域名）")
	sanPort := flag.Int("san-port", 443, "SAN 反查端口")
	sanTimeout := flag.Duration("san-timeout", 3*time.Second, "SAN 反查超时")
	sanLimit := flag.Int("san-limit", 30, "SAN 反查最多显示域名数")
	sanResolve := flag.Bool("san-resolve", false, "SAN 反查时解析每个域名")
	doDNSCompare := flag.Bool("dns-compare", false, "多 DNS 服务器对比（一致性与延迟）")
	dnsCompareServers := flag.String("dns-compare-servers", "223.5.5.5,119.29.29.29,114.114.114.114,8.8.8.8,1.1.1.1", "参与对比的 DNS 服务器")
	dnsCompareTimeout := flag.Duration("dns-compare-timeout", 3*time.Second, "单次 DNS 对比查询超时")
	doASNPath := flag.Bool("asnpath", false, "ASN 路径分析（逐跳运营商/跨境分析）")
	asnPathHop := flag.Int("asnpath-hop", 20, "ASN 路径分析最大跳数")
	doNetStat := flag.Bool("netstat", false, "IP 段归属地分布统计（省市/运营商占比）")
	netStatMax := flag.Int("netstat-max", 4096, "网段统计最多采样 IP 数")
	netStatTop := flag.Int("netstat-top", 10, "网段统计每类显示前 N 项")
	doFingerprint := flag.Bool("fingerprint", false, "服务指纹识别（抓 banner 识别服务与版本）")
	fpPorts := flag.String("fingerprint-ports", "22,80,443", "指纹识别端口，逗号/范围")
	fpTimeout := flag.Duration("fingerprint-timeout", 3*time.Second, "指纹识别超时")
	doMTU := flag.Bool("mtu", false, "路径 MTU 探测（DF 位试探）")
	mtuMin := flag.Int("mtu-min", 576, "MTU 探测最小负载")
	mtuMax := flag.Int("mtu-max", 1472, "MTU 探测最大负载")
	mtuTimeout := flag.Duration("mtu-timeout", 2*time.Second, "MTU 探测单次超时")
	doTrace6 := flag.Bool("trace6", false, "IPv6 路由跟踪")
	doUDP := flag.Bool("udp", false, "UDP 往返探测（DNS/NTP/自定义载荷，统计丢包与延迟）")
	udpPort := flag.Int("udp-port", 53, "UDP 目标端口")
	udpCount := flag.Int("udp-count", 3, "UDP 探测次数")
	udpTimeout := flag.Duration("udp-timeout", 2*time.Second, "UDP 单次等待响应超时")
	udpPayload := flag.String("udp-payload", "", "UDP 自定义载荷（十六进制字符串）")
	doQUIC := flag.Bool("quic", false, "QUIC/HTTP3 探测（构造 QUIC v1 Initial 包）")
	quicPort := flag.Int("quic-port", 443, "QUIC 目标 UDP 端口")
	quicTimeout := flag.Duration("quic-timeout", 3*time.Second, "QUIC 响应等待超时")
	doParis := flag.Bool("paris", false, "多路径路由跟踪（Paris Traceroute，暴露 ECMP 路径，需 root）")
	parisFlows := flag.Int("paris-flows", 4, "多路径跟踪每跳的探测流数")
	parisHop := flag.Int("paris-hop", 20, "多路径跟踪最大跳数")
	parisTimeout := flag.Duration("paris-timeout", 800*time.Millisecond, "多路径跟踪每流超时")
	doBW := flag.Bool("bw", false, "TCP/HTTP 吞吐测速（单流 + 多流聚合）")
	bwBytes := flag.Int64("bw-bytes", 8<<20, "测速下载总字节数")
	bwStreams := flag.Int("bw-streams", 4, "测速并发流数")
	bwTimeout := flag.Duration("bw-timeout", 10*time.Second, "测速单流超时")
	bwPort := flag.Int("bw-port", 0, "测速目标端口（0=自动选 80/443）")
	bwUpload := flag.Bool("bw-upload", false, "测速时同时测上传（仅内置/Cloudflare 端点）")
	bwServer := flag.Bool("bw-server", false, "启动内置测速服务端")
	bwListen := flag.String("bw-listen", "0.0.0.0:8080", "内置测速服务端监听地址")
	doDoH := flag.Bool("doh", false, "DNS over HTTPS 查询")
	dohURL := flag.String("doh-url", "https://dns.alidns.com/dns-query", "DoH 端点 URL")
	doDoT := flag.Bool("dot", false, "DNS over TLS 查询（853 端口）")
	dotServer := flag.String("dot-server", "dns.alidns.com:853", "DoT 服务器")
	doDNSSEC := flag.Bool("dnssec", false, "DNSSEC 签名与 AD 验证状态检查")
	secureDNSTimeout := flag.Duration("secure-dns-timeout", 3*time.Second, "DoH/DoT/DNSSEC 查询超时")
	doRoute := flag.Bool("route", false, "查看本机到目标的出口网卡、源 IP 与网关")
	iface := flag.String("iface", "", "绑定出口网卡名或源 IP（影响 DNS/TCP/UDP/raw ICMP 探测）")
	doRDAP := flag.Bool("rdap", false, "RDAP 查询（WHOIS 的 JSON 替代，支持域名和 IP）")
	rdapServer := flag.String("rdap-server", "", "直接指定 RDAP 服务器基础 URL（跳过 IANA 引导）")
	rdapTimeout := flag.Duration("rdap-timeout", 5*time.Second, "RDAP 查询超时")
	configFile := flag.String("config", "", "JSON 配置文件路径（键名与参数名一致，命令行优先）")
	batchFile := flag.String("batch", "", "批量目标文件（每行一个域名/IP，# 注释）")
	batchConcurrency := flag.Int("batch-concurrency", 8, "批量探测并发数")
	batchPing := flag.Bool("batch-ping", false, "批量探测时同时做 ICMP ping")
	batchHTTP := flag.Bool("batch-http", false, "批量探测时同时做 HTTP 探测")
	doWatch := flag.Bool("watch", false, "定时巡检模式（配合目标列表或 -batch 文件）")
	watchInterval := flag.Duration("watch-interval", 30*time.Second, "巡检间隔")
	watchCount := flag.Int("watch-count", 0, "巡检轮数，0 表示持续")
	watchLoss := flag.Float64("watch-loss", 20, "丢包率告警阈值（%）")
	watchLatency := flag.Float64("watch-latency", 200, "延迟告警阈值（ms）")
	watchCertDays := flag.Int("watch-cert-days", 14, "证书剩余天数告警阈值")
	doReport := flag.Bool("report", false, "生成一键体检报告（Markdown/HTML）")
	reportHTML := flag.Bool("report-html", false, "体检报告输出 HTML")
	reportOut := flag.String("report-out", "", "体检报告写入文件（默认输出到 stdout，- 表示 stdout）")
	reportPing := flag.Bool("report-ping", true, "体检报告包含 ping")
	reportHTTP := flag.Bool("report-http", true, "体检报告包含 HTTP/HTTPS 探测")
	reportCert := flag.Bool("report-cert", true, "体检报告包含证书检查")
	reportRoute := flag.Bool("report-route", true, "体检报告包含本机路由")
	reportDNSSEC := flag.Bool("report-dnssec", false, "体检报告包含 DNSSEC 检查")
	reportMTU := flag.Bool("report-mtu", false, "体检报告包含路径 MTU 探测")
	doTLSFP := flag.Bool("tlsfp", false, "TLS 能力矩阵（版本/密码套件/ALPN/证书指纹）")
	tlsfpPort := flag.Int("tlsfp-port", 443, "TLS 能力探测端口")
	tlsfpTimeout := flag.Duration("tlsfp-timeout", 3*time.Second, "TLS 能力探测超时")
	doBGP := flag.Bool("bgp", false, "BGP 路由与可见性查询（RIPEstat）")
	bgpRoutes := flag.Bool("bgp-routes", false, "显示 BGP 路由条数与 AS_PATH 样例")
	doGeoCheck := flag.Bool("geocheck", false, "多源 IP 归属地交叉校验（ip2region / ip-api / ipinfo）")
	geocheckTimeout := flag.Duration("geocheck-timeout", 5*time.Second, "在线归属地查询超时")
	doTUI := flag.Bool("tui", false, "实时路由面板（类 mtr，Ctrl+C 退出）")
	tuiInterval := flag.Duration("tui-interval", 1*time.Second, "面板刷新间隔")
	tuiCount := flag.Int("tui-count", 0, "面板轮数，0 表示持续")
	netstatHTML := flag.String("netstat-html", "", "网段分布输出 HTML 文件（- 表示 stdout）")
	outputFormat := flag.String("output", "text", "输出格式：text / json / csv / jsonl")
	showVersion := flag.Bool("version", false, "显示版本号后退出")

	// 配置文件优先于默认值，命令行显式参数优先于配置文件
	cfgPath := configPathFromArgs(os.Args[1:])
	if cfgPath == "" && *configFile != "" {
		cfgPath = *configFile
	}
	if cfgPath != "" {
		if err := applyConfig(cfgPath, flag.CommandLine); err != nil {
			fmt.Fprintln(os.Stderr, "加载配置文件失败:", err)
			os.Exit(1)
		}
	}
	flag.Parse()

	if *showVersion {
		fmt.Printf("nsnali %s\n", version)
		return
	}

	// 内置测速服务端无需 IP 库，直接启动
	if *bwServer {
		bwcfg = bwConfig{server: true, listen: *bwListen}
		runBWServer()
		return
	}
	// 解析出口绑定网卡 / IP
	if *iface != "" {
		ip, err := ifaceSourceIP(*iface)
		if err != nil {
			fmt.Fprintln(os.Stderr, "-iface 参数错误:", err)
			os.Exit(1)
		}
		boundSrcIP = ip
		fmt.Fprintf(os.Stderr, "出口绑定: %s (%s)\n", *iface, ip)
	}

	pcfg = pingConfig{enabled: *doPing, count: *pingCount, timeout: *pingTimeout}
	tcfg = traceConfig{enabled: *doTrace, maxHop: *traceHop, probes: 2, timeout: *traceTimeout}
	mcfg = mtrConfig{enabled: *doMTR, maxHop: *mtrHop, count: *mtrCount, rounds: *mtrRounds, timeout: *mtrTimeout}
	tcpcfg = tcpingConfig{enabled: *doTCPing, port: *tcpPort, count: *tcpCount, timeout: *tcpTimeout}
	certcfg = certConfig{enabled: *doCert, port: *certPort, timeout: *certTimeout, insecure: *certInsecure}
	ptrEnabled = *doPTR
	asnEnabled = *doASN
	whoisEnabled = *doWHOIS
	scfg = scanConfig{enabled: *doScan, ports: *scanPorts, concurrency: *scanConcurrency, timeout: *scanTimeout, maxHosts: *scanMaxHosts}
	hcfg = httpProbeConfig{enabled: *doHTTP, method: *httpMethod, timeout: *httpTimeout, insecure: *httpInsecure}
	sancfg = sanScanConfig{enabled: *doSAN, port: *sanPort, timeout: *sanTimeout, limit: *sanLimit, resolve: *sanResolve}
	dcmp = dnsCompareConfig{enabled: *doDNSCompare, servers: splitAndTrim(*dnsCompareServers), timeout: *dnsCompareTimeout, qtype: dns.TypeA, repeat: 1, showWarn: true}
	apcfg = asnPathConfig{enabled: *doASNPath, maxHop: *asnPathHop}
	nscfg = netStatConfig{enabled: *doNetStat, maxHosts: *netStatMax, topN: *netStatTop}
	fpcfg = fingerprintConfig{enabled: *doFingerprint, timeout: *fpTimeout, ports: *fpPorts}
	mtucfg = mtuConfig{enabled: *doMTU, minSize: *mtuMin, maxSize: *mtuMax, timeout: *mtuTimeout}
	trace6Enabled = *doTrace6
	ucfg = udpConfig{enabled: *doUDP, port: *udpPort, count: *udpCount, timeout: *udpTimeout, payload: *udpPayload}
	qcfg = quicConfig{enabled: *doQUIC, port: *quicPort, timeout: *quicTimeout}
	parcfg = parisConfig{enabled: *doParis, flows: *parisFlows, maxHop: *parisHop, timeout: *parisTimeout}
	bwcfg = bwConfig{enabled: *doBW, bytes: *bwBytes, streams: *bwStreams, timeout: *bwTimeout, port: *bwPort, upload: *bwUpload}
	sdnscfg = secureDNSConfig{doh: *doDoH, dohURL: *dohURL, dot: *doDoT, dotSrv: *dotServer,
		dnssec: *doDNSSEC, qtype: dns.TypeA, timeout: *secureDNSTimeout}
	rdapcfg = rdapConfig{enabled: *doRDAP, server: *rdapServer, timeout: *rdapTimeout}
	bcfg = batchConfig{file: *batchFile, concurrency: *batchConcurrency, ping: *batchPing, http: *batchHTTP}
	wcfg = watchConfig{enabled: *doWatch, interval: *watchInterval, count: *watchCount,
		lossThreshold: *watchLoss, latencyThreshold: *watchLatency, certDays: *watchCertDays}
	repcfg = reportConfig{enabled: *doReport, html: *reportHTML, out: *reportOut,
		ping: *reportPing, http: *reportHTTP, cert: *reportCert, route: *reportRoute,
		dnssec: *reportDNSSEC, mtu: *reportMTU}
	tlscfg = tlsfpConfig{enabled: *doTLSFP, port: *tlsfpPort, timeout: *tlsfpTimeout}
	bgpcfg = bgpConfig{enabled: *doBGP, routes: *bgpRoutes, timeout: 10 * time.Second}
	gccfg = geoCheckConfig{enabled: *doGeoCheck, timeout: *geocheckTimeout}
	tuicfg = tuiConfig{enabled: *doTUI, interval: *tuiInterval, count: *tuiCount}
	netstatHTMLPath = *netstatHTML
	ocfg = outputConfig{format: strings.ToLower(strings.TrimSpace(*outputFormat))}
	// jsonl：人类可读文本改道 stderr，stdout 只输出 JSON 行，便于管道消费
	if ocfg.format == "jsonl" {
		jsonlOut = os.Stdout
		os.Stdout = os.Stderr
	}

	srcs := mirrorList(*mirror)
	ensureDB(*v4db, "ip2region_v4.xdb", *update, srcs)
	if !*noV6 {
		ensureDB(*v6db, "ip2region_v6.xdb", *update, srcs)
	}
	if *update {
		return
	}
	if *noV6 {
		*v6db = ""
	}

	loadIP2Region(*v4db, *v6db)
	if ip2r != nil {
		defer ip2r.Close()
	}

	// 批量探测与定时巡检（目标来自 -batch 文件与/或位置参数）
	if bcfg.file != "" || wcfg.enabled {
		// 提前初始化 DNS 客户端，resolveA 等函数依赖它
		bootSrv := *server
		if _, _, err := net.SplitHostPort(bootSrv); err != nil {
			bootSrv = net.JoinHostPort(bootSrv, "53")
		}
		bootClient := &dns.Client{Timeout: *timeout}
		if boundSrcIP != nil {
			bootClient.Dialer = &net.Dialer{Timeout: *timeout, LocalAddr: localUDPAddr(nil)}
		}
		dnsClient, dnsServer = bootClient, bootSrv
		var targets []string
		if bcfg.file != "" {
			ts, err := readTargets(bcfg.file)
			if err != nil {
				fmt.Fprintln(os.Stderr, "读取目标文件失败:", err)
				os.Exit(1)
			}
			targets = append(targets, ts...)
		}
		targets = append(targets, flag.Args()...)
		if wcfg.enabled {
			runWatch(targets)
			return
		}
		if len(targets) == 0 {
			fmt.Fprintln(os.Stderr, "目标列表为空")
			os.Exit(1)
		}
		if err := runBatchTargets(targets); err != nil {
			fmt.Fprintln(os.Stderr, "批量探测失败:", err)
			os.Exit(1)
		}
		return
	}

	if flag.NArg() == 0 {
		naliMode()
		return
	}

	srv := *server
	host, _, err := net.SplitHostPort(srv)
	if err != nil {
		host = srv
		srv = net.JoinHostPort(srv, "53")
	}
	fmt.Printf("Server:\t%s\t[%s]\n\n", srv, region(host))

	c := &dns.Client{Timeout: *timeout}
	if boundSrcIP != nil {
		c.Dialer = &net.Dialer{Timeout: *timeout, LocalAddr: localUDPAddr(nil)}
	}
	dnsClient, dnsServer = c, srv
	types := parseTypes(*qtypes)
	for _, arg := range flag.Args() {
		// 一键体检报告（Markdown/HTML/JSON）
		if repcfg.enabled {
			if err := runReport(arg); err != nil {
				fmt.Fprintln(os.Stderr, "生成报告失败:", err)
			}
			continue
		}
		// 实时路由面板
		if tuicfg.enabled {
			runTUI(arg)
			continue
		}
		// TLS 能力矩阵
		if tlscfg.enabled {
			fmt.Println(tlsFingerprint(arg))
			fmt.Println()
			continue
		}
		// BGP 信息查询
		if bgpcfg.enabled {
			fmt.Println(bgpProbe(arg))
			fmt.Println()
			continue
		}
		// 多源归属地交叉校验
		if gccfg.enabled {
			fmt.Println(geoCheckProbe(arg))
			fmt.Println()
			continue
		}
		// mtr 是持续全屏模式，单独运行每个目标后跳过其它探测
		if mcfg.enabled {
			target := arg
			if net.ParseIP(arg) == nil { // 域名：解析出首个 A 记录
				ips := resolveA(arg)
				if len(ips) == 0 {
					fmt.Printf("mtr: 无法解析域名 %s 的 A 记录\n", arg)
					continue
				}
				target = ips[0]
			}
			runMTR(target)
			continue
		}
		// scan 独立模式（IP / CIDR / 范围 / ASN）
		if scfg.enabled {
			fmt.Println(runScan(arg))
			continue
		}
		// netstat 独立模式（网段归属地分布统计 / HTML 可视化）
		if nscfg.enabled || netstatHTMLPath != "" {
			if netstatHTMLPath != "" {
				if err := writeNetStatHTML(arg, netstatHTMLPath); err != nil {
					fmt.Fprintln(os.Stderr, "生成网段分布 HTML 失败:", err)
				}
			} else {
				fmt.Println(netStat(arg))
				fmt.Println()
			}
			continue
		}
		// mtu 独立模式（路径 MTU 探测）
		if mtucfg.enabled {
			fmt.Println(appendMTU("", arg))
			fmt.Println()
			continue
		}
		// route 独立模式（本机路由表/出口网卡）
		if *doRoute {
			fmt.Println(routeProbe(arg))
			fmt.Println()
			continue
		}
		// rdap 独立模式（WHOIS 的 JSON 替代）
		if rdapcfg.enabled {
			fmt.Println(rdapProbe(arg))
			fmt.Println()
			continue
		}
		// 独立模式：仅启用一个功能时直接针对参数运行；
		// 多个功能组合时走下面的 lookup 主流程，由各功能自行追加结果。
		secureEnabled := sdnscfg.doh || sdnscfg.dot || sdnscfg.dnssec
		soloCount := 0
		for _, e := range []bool{pcfg.enabled, tcfg.enabled, tcpcfg.enabled, certcfg.enabled,
			hcfg.enabled, sancfg.enabled, dcmp.enabled, apcfg.enabled, fpcfg.enabled, whoisEnabled,
			ucfg.enabled, qcfg.enabled, parcfg.enabled, bwcfg.enabled, secureEnabled} {
			if e {
				soloCount++
			}
		}
		// asn / ptr 属于附加信息而非独立探测模式，不计入 soloCount，
		// 这样 "-ping -ptr -asn" 组合会走主流程，各字段都能填进结构化输出。
		if soloCount == 1 && !asnEnabled && !ptrEnabled {
			rec := resultRecord{Type: "PROBE", Value: arg, Region: region(arg)}
			switch {
			case pcfg.enabled: // ICMP 探测
				fmt.Println(appendPing("", arg))
				if r, err := pingIP(arg); err == nil {
					rec.Type = "IP"
					rec.Ping = &pingInfo{
						MinMs: ms(r.Min), AvgMs: ms(r.Avg), MaxMs: ms(r.Max),
						Loss: r.Loss, Engine: r.Via,
					}
				}
			case tcfg.enabled: // 路由跟踪
				fmt.Println(appendTrace("", arg))
				rec.Type = "IP"
			case tcpcfg.enabled: // TCP 端口测速
				runTCPingOnly(arg)
				rec.Type = "IP"
			case certcfg.enabled: // HTTPS 证书检查
				fmt.Println(certCheck(arg))
				rec.Type = "IP"
			case whoisEnabled: // WHOIS 注册信息
				fmt.Println(appendWHOIS("", arg))
				rec.Type = "WHOIS"
			case hcfg.enabled: // HTTP/HTTPS 探测
				fmt.Println(httpProbe(arg))
				rec.Type = "HTTP"
			case sancfg.enabled: // 证书 SAN 反查
				fmt.Println(sanScan(arg))
				rec.Type = "SAN"
			case dcmp.enabled: // 多 DNS 对比
				fmt.Println(dnsCompare(arg))
				rec.Type = "DNS"
			case apcfg.enabled: // ASN 路径分析
				fmt.Println(appendASNPath("", arg))
				rec.Type = "IP"
			case fpcfg.enabled: // 服务指纹识别
				ports, err := parsePorts(fpcfg.ports)
				if err != nil {
					fmt.Println("指纹识别端口错误: " + err.Error())
				} else {
					fmt.Println(appendFingerprint("", arg, ports))
					rec.Type = "IP"
					for _, m := range fingerprintPorts(arg, ports) {
						rec.Services = append(rec.Services, serviceInfo{
							Port: m.Port, Service: m.Service, Version: m.Version, Detail: m.Detail,
						})
					}
				}
			case ucfg.enabled: // UDP 探测
				fmt.Println(udpProbe(arg))
				rec.Type = "UDP"
			case qcfg.enabled: // QUIC 探测
				fmt.Println(quicProbe(arg))
				rec.Type = "QUIC"
			case parcfg.enabled: // 多路径路由跟踪
				fmt.Println(appendParis("", arg))
				rec.Type = "IP"
			case bwcfg.enabled: // 吞吐测速
				out, bi := bwProbe(arg)
				fmt.Println(out)
				rec.Type = "BW"
				rec.BW = bi
			case secureEnabled: // DoH / DoT / DNSSEC
				fmt.Println(secureDNSProbe(arg))
				rec.Type = "DNS"
			}
			if structuredOutput() {
				addRecord(rec)
			}
			fmt.Println()
			continue
		}
		if net.ParseIP(arg) != nil { // 参数本身是 IP，直接查归属地
			line := fmt.Sprintf("%s\t[%s]", arg, region(arg))
			rec := resultRecord{Type: "IP", Value: arg, Region: region(arg)}
			if asnEnabled {
				line = appendASN(line, arg)
				if info := lookupASN(arg); info != nil {
					rec.ASN = "AS" + strings.TrimPrefix(info.AS, "AS")
					rec.ASNName = info.Name
				}
			}
			if ptrEnabled {
				line = appendPTR(line, arg)
				rec.PTR = reversePTR(arg)
			}
			if pcfg.enabled {
				line = appendPing(line, arg)
				if r, err := pingIP(arg); err == nil {
					rec.Ping = &pingInfo{
						MinMs: ms(r.Min), AvgMs: ms(r.Avg), MaxMs: ms(r.Max),
						Loss: r.Loss, Engine: r.Via,
					}
				}
			}
			if tcfg.enabled {
				line = appendTrace(line, arg)
			}
			if apcfg.enabled {
				line = appendASNPath(line, arg)
			}
			if tcpcfg.enabled {
				line = appendTCPing(line, arg)
			}
			if trace6Enabled {
				line = appendTraceV6(line, arg)
			}
			if mtucfg.enabled {
				line = appendMTU(line, arg)
			}
			if hcfg.enabled {
				line = appendHTTP(line, arg)
			}
			if fpcfg.enabled {
				if ports, err := parsePorts(fpcfg.ports); err == nil {
					line = appendFingerprint(line, arg, ports)
					for _, m := range fingerprintPorts(arg, ports) {
						rec.Services = append(rec.Services, serviceInfo{
							Port: m.Port, Service: m.Service, Version: m.Version, Detail: m.Detail,
						})
					}
				}
			}
			if mtucfg.enabled {
				if res := probeMTU(arg); res.Err == "" {
					rec.MTU = &mtuInfo{MTU: res.Final, Payload: res.Payload}
				}
			}
			line, bi := appendDiagnostics(line, arg)
			rec.BW = bi
			fmt.Println(line)
			if structuredOutput() {
				addRecord(rec)
			}
			fmt.Println()
			continue
		}
		lookup(c, arg, srv, types)
		fmt.Println()
	}
	// 结构化输出（-output json / csv）
	if err := outputResults(); err != nil {
		fmt.Fprintf(os.Stderr, "输出结构化结果失败: %v\n", err)
	}
}
