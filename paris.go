package main

// Paris Traceroute（多路径路由跟踪）：
// 传统 traceroute 固定 ICMP ID/Seq，在开启 ECMP 负载分担的网络里只能看到一条路径。
// 本实现固定 TTL、变化 ICMP ID（即变化五元组哈希输入），对同一 TTL 发多条流，
// 收集所有不同的应答节点，从而暴露并行路径与负载分担。需要 root 或 CAP_NET_RAW。

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type parisConfig struct {
	enabled bool
	flows   int
	maxHop  int
	timeout time.Duration
}

var parcfg parisConfig

// parisTrace 执行多路径跟踪，返回多行文本。
func parisTrace(dst net.IP) string {
	if dst == nil || dst.To4() == nil {
		return "  Paris:\t仅支持 IPv4 目标"
	}
	listen := "0.0.0.0"
	if boundSrcIP != nil && boundSrcIP.To4() != nil {
		listen = boundSrcIP.To4().String()
	}
	conn, err := icmp.ListenPacket("ip4:icmp", listen)
	if err != nil {
		return fmt.Sprintf("  Paris:\t需要 root 或 CAP_NET_RAW 权限 (%v)", err)
	}
	defer conn.Close()

	baseID := os.Getpid() & 0x7fff
	flows := max(1, parcfg.flows)
	var b strings.Builder
	fmt.Fprintf(&b, "  Paris Trace to %s (flows=%d, maxHop=%d):", dst, flows, parcfg.maxHop)

	seenIPs := map[string]bool{}
	divergent := 0
	reached := false

	for ttl := 1; ttl <= parcfg.maxHop; ttl++ {
		if err := conn.IPv4PacketConn().SetTTL(ttl); err != nil {
			fmt.Fprintf(&b, "\n    设置 TTL=%d 失败: %v", ttl, err)
			break
		}
		// 同一 TTL 下按流收集不同应答节点，保留首次出现顺序
		var order []string
		rttMap := map[string][]float64{}
		for f := 0; f < flows; f++ {
			id := (baseID + f*0x1111) & 0xffff
			seq := ttl*256 + f
			wm := icmp.Message{
				Type: ipv4.ICMPTypeEcho,
				Body: &icmp.Echo{ID: id, Seq: seq, Data: traceData},
			}
			wb, err := wm.Marshal(nil)
			if err != nil {
				continue
			}
			start := time.Now()
			if _, err := conn.WriteTo(wb, &net.IPAddr{IP: dst}); err != nil {
				continue
			}
			deadline := start.Add(parcfg.timeout)
			for {
				_ = conn.SetReadDeadline(deadline)
				rb := make([]byte, 1500)
				n, peer, err := conn.ReadFrom(rb)
				if err != nil {
					break // 超时或到达本流截止时间
				}
				rm, err := icmp.ParseMessage(1, rb[:n])
				if err != nil {
					continue
				}
				hit := false
				switch body := rm.Body.(type) {
				case *icmp.TimeExceeded:
					gotID, gotSeq := echoIDSeq(body.Data)
					hit = gotID == id && gotSeq == seq
				case *icmp.Echo:
					if body.ID == id && body.Seq == seq {
						hit = true
						reached = true
					}
				}
				if !hit {
					continue
				}
				ip := peerIP(peer)
				if ip == nil {
					break
				}
				s := ip.String()
				if _, ok := rttMap[s]; !ok {
					order = append(order, s)
					rttMap[s] = nil
				}
				rttMap[s] = append(rttMap[s], ms(time.Since(start)))
				break
			}
		}
		if len(order) == 0 {
			fmt.Fprintf(&b, "\n    %2d  *", ttl)
			continue
		}
		if len(order) > 1 {
			divergent++
		}
		fmt.Fprintf(&b, "\n    %2d", ttl)
		for _, s := range order {
			seenIPs[s] = true
			var rs []string
			for _, r := range rttMap[s] {
				rs = append(rs, fmt.Sprintf("%.1fms", r))
			}
			fmt.Fprintf(&b, "\n       %-15s [%s]  %s", s, region(s), strings.Join(rs, " "))
		}
		if reached {
			break
		}
	}
	fmt.Fprintf(&b, "\n    汇总: 发现 %d 个不同的应答节点，%d 跳存在多路径/负载分担", len(seenIPs), divergent)
	return b.String()
}

func appendParis(line, host string) string {
	ip := net.ParseIP(host)
	if ip == nil {
		ips := resolveA(host)
		if len(ips) == 0 {
			return line + fmt.Sprintf("\n  Paris:\t无法解析域名 %s 的 A 记录", host)
		}
		ip = net.ParseIP(ips[0])
	}
	return line + "\n" + parisTrace(ip)
}
