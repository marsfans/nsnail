package main

// 实时路由面板：纯标准库 ANSI 全屏刷新（不引入 TUI 框架，保证 18 平台可编译）。
// 复用 mtr 的探测与统计逻辑，每轮清屏重绘，按丢包/延迟阈值着色，Ctrl+C 退出。

import (
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
)

type tuiConfig struct {
	enabled  bool
	interval time.Duration
	count    int
}

var tuicfg tuiConfig

const (
	ansiReset  = "\033[0m"
	ansiRed    = "\033[31m"
	ansiYellow = "\033[33m"
	ansiGreen  = "\033[32m"
	ansiCyan   = "\033[36m"
	ansiBold   = "\033[1m"
	ansiClear  = "\033[H\033[2J"
)

// runTUI 启动实时路由面板。
func runTUI(target string) {
	ip := net.ParseIP(target)
	if ip == nil {
		ips := resolveA(target)
		if len(ips) == 0 {
			fmt.Printf("tui: 无法解析域名 %s 的 A 记录\n", target)
			return
		}
		ip = net.ParseIP(ips[0])
	}
	if ip == nil || ip.To4() == nil {
		fmt.Printf("tui: 仅支持 IPv4 目标: %s\n", target)
		return
	}
	listen := "0.0.0.0"
	if boundSrcIP != nil && boundSrcIP.To4() != nil {
		listen = boundSrcIP.To4().String()
	}
	conn, err := icmp.ListenPacket("ip4:icmp", listen)
	if err != nil {
		fmt.Printf("tui: 需要 root 或 CAP_NET_RAW 权限 (%v)\n", err)
		return
	}
	defer conn.Close()

	id := os.Getpid() & 0xffff
	stats := make([]*mtrStat, mcfg.maxHop)
	for i := range stats {
		stats[i] = &mtrStat{min: math.MaxFloat64, seen: map[string]int{}}
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)

	start := time.Now()
	targetHop := mcfg.maxHop
	round := 0
	for {
		round++
		mtrRound(conn, id, ip, stats, &targetHop, mcfg.maxHop, mcfg.count, mcfg.timeout)
		fmt.Print(ansiClear)
		fmt.Print(renderTUI(stats, targetHop, round, ip.String(), time.Since(start)))
		if tuicfg.count > 0 && round >= tuicfg.count {
			break
		}
		select {
		case <-stop:
			fmt.Println("\n已退出实时面板")
			return
		case <-time.After(tuicfg.interval):
		}
	}
}

// renderTUI 生成一帧面板文本（纯函数，便于测试）。
func renderTUI(stats []*mtrStat, targetHop, round int, target string, elapsed time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%snsnali 实时路由面板%s  目标: %s  轮次: %d  已运行: %s\n",
		ansiBold, ansiReset, target, round, elapsed.Truncate(time.Second))
	b.WriteString("──────────────────────────────────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, " %-3s %-16s %-38s %7s %8s %8s %8s %8s\n", "Hop", "IP", "Region", "Loss%", "Avg", "Min", "Max", "StDev")
	for i := 0; i < targetHop && i < len(stats); i++ {
		st := stats[i]
		ip := dominantIP(st.seen)
		reg := ""
		if ip != "" {
			reg = region(ip)
		}
		loss := 100.0
		if st.sent > 0 {
			loss = float64(st.sent-st.recv) / float64(st.sent) * 100
		}
		avg, mn, mx, sd := 0.0, 0.0, 0.0, 0.0
		if st.recv > 0 {
			avg = st.sum / float64(st.recv)
			mn = st.min
			mx = st.max
			variance := st.sumsq/float64(st.recv) - avg*avg
			if variance > 0 {
				sd = math.Sqrt(variance)
			}
		}
		color := ansiGreen
		if loss >= 50 {
			color = ansiRed
		} else if loss >= 10 {
			color = ansiYellow
		}
		lossStr := fmt.Sprintf("%.1f%%", loss)
		avgStr, minStr, maxStr, sdStr := "-", "-", "-", "-"
		if st.recv > 0 {
			avgStr = fmt.Sprintf("%.1fms", avg)
			minStr = fmt.Sprintf("%.1fms", mn)
			maxStr = fmt.Sprintf("%.1fms", mx)
			sdStr = fmt.Sprintf("%.1fms", sd)
		}
		if ip == "" {
			ip = "???"
		}
		regRunes := []rune(reg)
		if len(regRunes) > 38 {
			reg = string(regRunes[:35]) + "..."
		}
		fmt.Fprintf(&b, " %-3d %-16s %-38s %s%7s%s %8s %8s %8s %8s\n",
			i+1, ip, reg, color, lossStr, ansiReset, avgStr, minStr, maxStr, sdStr)
	}
	b.WriteString("──────────────────────────────────────────────────────────────────────────────────────────────\n")
	fmt.Fprintf(&b, "%sCtrl+C 退出%s  每 %s 刷新，每跳 %d 包\n", ansiCyan, ansiReset, tuicfg.interval, mcfg.count)
	return b.String()
}
