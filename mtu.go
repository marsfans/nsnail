package main

// 路径 MTU 探测（PMTU 发现）：发送带 DF（Don't Fragment）标志的大包，
// 找出路径上不会触发分片的最大报文大小。
// 排查场景：
//   - VPN/隧道环境下大包被丢、网页打开慢或卡住
//   - 某些路径 PMTU 黑洞导致 TCP 握手后数据传输卡顿
//   - 排查"小包通、大包不通"的问题
//
// 实现：用系统 ping 的 DF 模式（Linux: -M do / BSD 系: -D）二分查找。
// 设置 DF 后，若包超过路径 MTU，中间路由会回 ICMP "需要分片"，
// iputils 会直接报出 "message too long, mtu=N"，据此收敛。

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type mtuConfig struct {
	enabled bool
	minSize int
	maxSize int
	timeout time.Duration
}

var mtucfg mtuConfig

// mtuResult 记录一次 MTU 探测的过程。
type mtuResult struct {
	Final   int       // 探测出的路径 MTU
	Payload int       // 对应的 ICMP 负载长度
	Steps   []mtuStep // 试探过程
	Err     string
}

type mtuStep struct {
	Size    int
	OK      bool
	MTUHint int // 从报错中读到的 MTU 提示
}

// reMTUHint 匹配 iputils ping 的 "message too long, mtu=1300" 提示。
var reMTUHint = regexp.MustCompile(`mtu[= ]\s*(\d+)`)

// probeMTU 探测到目标的路径 MTU。
func probeMTU(ip string) mtuResult {
	res := mtuResult{}
	if net.ParseIP(ip) == nil {
		res.Err = "无效的 IP 地址"
		return res
	}
	if !hasDFPing() {
		res.Err = "当前系统的 ping 不支持设置 DF 标志（需要 Linux iputils 或 BSD 系 ping）"
		return res
	}

	// 二分查找：找最大的可用负载
	lo, hi := mtucfg.minSize, mtucfg.maxSize
	best := 0

	for lo <= hi {
		mid := (lo + hi) / 2
		ok, hint := pingWithDF(ip, mid)
		res.Steps = append(res.Steps, mtuStep{Size: mid, OK: ok, MTUHint: hint})
		if ok {
			best = mid
			lo = mid + 1
			continue
		}
		if hint > 0 {
			// 报错里带了具体 MTU，直接跳过去
			hi = hint - 28 - 1
			if hi < mtucfg.minSize-1 {
				hi = mtucfg.minSize - 1
			}
			continue
		}
		hi = mid - 1
	}

	if best == 0 {
		res.Err = fmt.Sprintf("未找到可用 MTU（%d~%d 字节负载均被拒绝）", mtucfg.minSize, mtucfg.maxSize)
		return res
	}
	res.Final = best + 28 // IP 头 20 + ICMP 头 8
	res.Payload = best
	return res
}

// hasDFPing 判断系统 ping 是否支持设置 DF 标志。
func hasDFPing() bool {
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		return true
	}
	return false
}

// pingWithDF 用带 DF 标志的 ping 发送指定大小的包，返回是否成功、报错中的 MTU 提示。
func pingWithDF(ip string, payloadSize int) (bool, int) {
	sec := int(mtucfg.timeout.Seconds())
	if sec < 1 {
		sec = 1
	}
	var args []string
	switch runtime.GOOS {
	case "darwin", "freebsd", "openbsd", "netbsd", "dragonfly":
		// BSD 系：-D 表示 don't fragment，-s 指定负载大小
		args = []string{"-D", "-c", "1", "-W", strconv.Itoa(sec), "-s", strconv.Itoa(payloadSize), ip}
	default: // linux
		args = []string{"-M", "do", "-c", "1", "-W", strconv.Itoa(sec), "-s", strconv.Itoa(payloadSize), ip}
	}

	// 硬超时兜底
	ctx, cancel := context.WithTimeout(context.Background(), mtucfg.timeout+2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ping", args...)
	out, _ := cmd.CombinedOutput()
	raw := string(out)

	if m := reMTUHint.FindStringSubmatch(raw); m != nil {
		if v, e := strconv.Atoi(m[1]); e == nil {
			return false, v
		}
	}
	// 收到回复即为成功
	if strings.Contains(raw, "bytes from") {
		return true, 0
	}
	return false, 0
}

// appendMTU 把 MTU 探测结果追加到 line 后返回。
func appendMTU(line, ip string) string {
	res := probeMTU(ip)
	if res.Err != "" {
		return line + fmt.Sprintf("\n  MTU:\t%s", res.Err)
	}
	var b strings.Builder
	b.WriteString(line)
	fmt.Fprintf(&b, "\n  MTU:\t%d 字节 (ICMP 负载 %d)", res.Final, res.Payload)
	if res.Final < 1500 {
		fmt.Fprintf(&b, "\n    注意:     低于标准以太网 MTU(1500)，可能存在隧道或分片限制")
	}
	if len(res.Steps) > 1 {
		b.WriteString("\n    过程:")
		for _, s := range res.Steps {
			if s.OK {
				fmt.Fprintf(&b, "\n      负载 %5d 字节 → 通过", s.Size)
			} else if s.MTUHint > 0 {
				fmt.Fprintf(&b, "\n      负载 %5d 字节 → 被拒 (提示 MTU %d)", s.Size, s.MTUHint)
			} else {
				fmt.Fprintf(&b, "\n      负载 %5d 字节 → 被拒", s.Size)
			}
		}
	}
	return b.String()
}
