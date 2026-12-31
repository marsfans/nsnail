package main

// 本机路由窗口与出口绑定：
// -route 查询"访问某个目标时本机实际走哪块网卡、哪个网关"，结合归属地标注下一跳位置；
// -iface 指定出口网卡名或源 IP，让 DNS / TCP / UDP / raw ICMP 探测都从该接口发出，
// 用于多线 BGP 主机上分别测试电信/联通/移动等线路的质量。

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

type routeEntry struct {
	Dest    net.IP
	Mask    net.IPMask
	Gateway net.IP
	Iface   string
	Metric  int
}

// linuxRouteEntries 解析 /proc/net/route（十六进制字段为小端序的 32 位值）。
func linuxRouteEntries() ([]routeEntry, error) {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}
	var out []routeEntry
	for i, line := range strings.Split(string(data), "\n") {
		if i == 0 {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		dest := hexToIP(f[1])
		gw := hexToIP(f[2])
		mask := net.IPMask(hexToIP(f[7]).To4())
		if dest == nil || gw == nil || mask == nil {
			continue
		}
		metric, _ := strconv.Atoi(f[6])
		out = append(out, routeEntry{Dest: dest.To4(), Mask: mask, Gateway: gw.To4(), Iface: f[0], Metric: metric})
	}
	return out, nil
}

// hexToIP 将 /proc/net/route 的小端十六进制字转为 net.IP。
func hexToIP(s string) net.IP {
	if len(s) != 8 {
		return nil
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		v, err := strconv.ParseUint(s[i*2:i*2+2], 16, 8)
		if err != nil {
			return nil
		}
		b[3-i] = byte(v)
	}
	return net.IP(b)
}

// matchRoute 按最长前缀匹配 + 最小 metric 选择路由。
func matchRoute(entries []routeEntry, dst net.IP) *routeEntry {
	dst4 := dst.To4()
	if dst4 == nil {
		return nil
	}
	var best *routeEntry
	bestBits, bestMetric := -1, 1<<30
	for i := range entries {
		e := &entries[i]
		if len(e.Mask) != 4 {
			continue
		}
		if !dst4.Mask(e.Mask).Equal(e.Dest.Mask(e.Mask)) {
			continue
		}
		bits, _ := e.Mask.Size()
		if bits > bestBits || (bits == bestBits && e.Metric < bestMetric) {
			best, bestBits, bestMetric = e, bits, e.Metric
		}
	}
	return best
}

// systemRouteFallback 在非 Linux 或 /proc 不可用时调用系统命令查看路由。
func systemRouteFallback(dst string) string {
	var name string
	var args []string
	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		name, args = "netstat", []string{"-rn", "-f", "inet"}
	case "windows":
		name, args = "route", []string{"print", "-4"}
	default:
		name, args = "ip", []string{"route", "get", dst}
	}
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("    无法读取系统路由表 (%s %v)", name, err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var keep []string
	for _, l := range lines {
		if strings.Contains(l, dst) || strings.Contains(l, "default") || strings.Contains(l, "0.0.0.0") {
			keep = append(keep, "    "+strings.TrimSpace(l))
		}
		if len(keep) >= 6 {
			break
		}
	}
	if len(keep) == 0 {
		for i, l := range lines {
			if i >= 4 {
				break
			}
			keep = append(keep, "    "+strings.TrimSpace(l))
		}
	}
	return "    系统路由表 (" + name + "):\n" + strings.Join(keep, "\n")
}

// routeProbe 查询到目标的出口网卡、源 IP、网关与归属地。
func routeProbe(target string) string {
	dstIP := net.ParseIP(target)
	if dstIP == nil {
		ips := resolveA(target)
		if len(ips) == 0 {
			return fmt.Sprintf("  Route:\t无法解析域名 %s 的 A 记录", target)
		}
		dstIP = net.ParseIP(ips[0])
	}
	dst4 := dstIP.To4()
	if dst4 == nil {
		return fmt.Sprintf("  Route:\t%s 是 IPv6，当前仅支持 IPv4 路由表查看", target)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "  Route to %s [%s]:", dst4, region(dst4.String()))

	// UDP connect 只做路由选择，不实际发包，可拿到内核选定的源 IP
	probeConn, err := net.Dial("udp4", net.JoinHostPort(dst4.String(), "80"))
	if err == nil {
		if ua, ok := probeConn.LocalAddr().(*net.UDPAddr); ok {
			fmt.Fprintf(&b, "\n    源 IP:     %s [%s]", ua.IP, region(ua.IP.String()))
		}
		probeConn.Close()
	}

	entries, err := linuxRouteEntries()
	if err == nil {
		if r := matchRoute(entries, dst4); r != nil {
			bits, _ := r.Mask.Size()
			prefix := net.IPNet{IP: r.Dest, Mask: r.Mask}
			fmt.Fprintf(&b, "\n    出口网卡:  %s", r.Iface)
			if mac, err := os.ReadFile("/sys/class/net/" + r.Iface + "/address"); err == nil {
				fmt.Fprintf(&b, " (%s)", strings.TrimSpace(string(mac)))
			}
			fmt.Fprintf(&b, "\n    匹配路由:  %s (metric=%d)", prefix.String(), r.Metric)
			if r.Gateway.IsUnspecified() {
				fmt.Fprintf(&b, "\n    下一跳:    直连 (on-link)")
			} else {
				fmt.Fprintf(&b, "\n    下一跳:    %s [%s]", r.Gateway, region(r.Gateway.String()))
			}
			if boundSrcIP != nil {
				fmt.Fprintf(&b, "\n    出口绑定:  %s (-iface 已生效)", boundSrcIP)
			}
			_ = bits
			return b.String()
		}
	}
	b.WriteString("\n" + systemRouteFallback(dst4.String()))
	return b.String()
}
