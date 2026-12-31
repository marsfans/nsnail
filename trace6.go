package main

// IPv6 路由跟踪：与 IPv4 版 trace 对称，使用 ICMPv6 的 Hop Limit 机制。
// ICMPv6 用 Type 3 (Time Exceeded) 表示跳数耗尽，与 IPv4 的解析方式一致，
// 但包匹配要从原始 IPv6 报文头里取 Echo ID/Seq（偏移与 IPv4 不同）。
// 需要 root 或 CAP_NET_RAW 权限。

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

// traceHopsV6 执行 IPv6 路由跟踪，逐跳返回结果。
func traceHopsV6(dst net.IP) ([]traceHop, error) {
	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		return nil, fmt.Errorf("需要 root 或 CAP_NET_RAW 权限 (%v)", err)
	}
	defer conn.Close()

	p6 := conn.IPv6PacketConn()
	id := os.Getpid() & 0xffff
	var hops []traceHop

	for ttl := 1; ttl <= tcfg.maxHop; ttl++ {
		if err := p6.SetHopLimit(ttl); err != nil {
			return hops, fmt.Errorf("设置 Hop Limit=%d 失败: %v", ttl, err)
		}
		rtts := make([]string, 0, tcfg.probes)
		var hopIP net.IP
		reached := false

		for p := 0; p < tcfg.probes; p++ {
			seq := ttl*256 + p
			wm := icmp.Message{
				Type: ipv6.ICMPTypeEchoRequest,
				Body: &icmp.Echo{ID: id, Seq: seq, Data: traceData},
			}
			wb, err := wm.Marshal(nil)
			if err != nil {
				return hops, fmt.Errorf("构造探测包失败: %v", err)
			}
			start := time.Now()
			if _, err := conn.WriteTo(wb, &net.IPAddr{IP: dst}); err != nil {
				return hops, fmt.Errorf("发送探测包失败: %v", err)
			}
			conn.SetReadDeadline(start.Add(tcfg.timeout))
			rb := make([]byte, 1500)
			n, peer, err := conn.ReadFrom(rb)
			if err != nil {
				rtts = append(rtts, "*ms")
				continue
			}
			rtt := time.Since(start)
			rm, err := icmp.ParseMessage(6, rb[:n])
			if err != nil {
				rtts = append(rtts, "*ms")
				continue
			}
			switch body := rm.Body.(type) {
			case *icmp.TimeExceeded:
				// 从原始 IPv6 报文里取 Echo ID/Seq，只认自己发的包
				gotID, gotSeq := echoIDSeqV6(body.Data)
				if gotID != id || gotSeq != seq {
					rtts = append(rtts, "*ms")
					continue
				}
				hopIP = peerIP(peer)
				rtts = append(rtts, fmt.Sprintf("%.1fms", ms(rtt)))
			case *icmp.Echo:
				if body.ID != id || body.Seq != seq {
					rtts = append(rtts, "*ms")
					continue
				}
				hopIP = peerIP(peer)
				rtts = append(rtts, fmt.Sprintf("%.1fms", ms(rtt)))
				reached = true
			default:
				rtts = append(rtts, "*ms")
			}
		}

		hops = append(hops, traceHop{TTL: ttl, IP: hopIP, RTTs: rtts, Reached: reached})
		if reached {
			break
		}
	}
	return hops, nil
}

// echoIDSeqV6 从 ICMPv6 Time Exceeded 携带的原始 IPv6 报文里提取 Echo 的 ID 和 Seq。
// IPv6 头固定 40 字节（无选项头时），其后是 ICMPv6 Echo 头：Type(1) Code(1) Checksum(2) ID(2) Seq(2)
func echoIDSeqV6(data []byte) (int, int) {
	const v6HeaderLen = 40
	if len(data) < v6HeaderLen+8 {
		return -1, -1
	}
	// ICMPv6 头：type(0) code(1) cksum(2-3) id(4-5) seq(6-7)
	return int(data[v6HeaderLen+4])<<8 | int(data[v6HeaderLen+5]),
		int(data[v6HeaderLen+6])<<8 | int(data[v6HeaderLen+7])
}

// trace6Enabled 控制是否对 IPv6 地址执行路由跟踪。
var trace6Enabled bool

// appendTraceV6 执行 IPv6 路由跟踪并把逐跳结果追加到 line 后返回。
func appendTraceV6(line, ip string) string {
	dst := net.ParseIP(ip)
	if dst == nil || dst.To4() != nil {
		return line + fmt.Sprintf("\n  Trace6:\t仅支持 IPv6，跳过 %s", ip)
	}
	hops, err := traceHopsV6(dst)
	if err != nil {
		return line + fmt.Sprintf("\n  Trace6:\t%v", err)
	}
	var b strings.Builder
	b.WriteString(line)
	fmt.Fprintf(&b, "\n  Trace6 to %s:", ip)
	for _, h := range hops {
		if h.IP == nil {
			fmt.Fprintf(&b, "\n    %2d  %s", h.TTL, strings.Join(h.RTTs, "  "))
			continue
		}
		fmt.Fprintf(&b, "\n    %2d  %-40s  %s", h.TTL, h.IP.String(), strings.Join(h.RTTs, "  "))
	}
	return b.String()
}
