package main

// 网络出口绑定：供 -iface 统一控制 DNS、TCP、UDP、raw ICMP 等探测的源地址。
// 这样在多网卡 / 多线 BGP 主机上，可以明确指定从哪条线路发起探测。

import (
	"fmt"
	"net"
	"time"
)

var boundSrcIP net.IP // 由 -iface 解析出的源 IP（nil 表示交给系统路由选择）

// localUDPAddr 返回受 -iface 约束的 UDP 本地地址。
func localUDPAddr(ip net.IP) *net.UDPAddr {
	if boundSrcIP == nil {
		return nil
	}
	src := boundSrcIP
	if ip != nil && ip.To4() == nil && src.To4() != nil {
		return nil // IPv6 目标不能用 IPv4 源地址绑定
	}
	return &net.UDPAddr{IP: src}
}

// localTCPAddr 返回受 -iface 约束的 TCP 本地地址。
func localTCPAddr(ip net.IP) *net.TCPAddr {
	if boundSrcIP == nil {
		return nil
	}
	src := boundSrcIP
	if src.To4() == nil && ip != nil && ip.To4() != nil {
		return nil
	}
	return &net.TCPAddr{IP: src}
}

// dialTimeout 是受 -iface 约束的 TCP 拨号封装。
func dialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	return d.Dial(network, address)
}

// ifaceSourceIP 根据网卡名或 IP 字符串解析出可用于出口绑定的 IPv4 地址。
func ifaceSourceIP(spec string) (net.IP, error) {
	if ip := net.ParseIP(spec); ip != nil {
		if ip.To4() == nil {
			return nil, fmt.Errorf("出口绑定当前仅支持 IPv4 地址")
		}
		return ip.To4(), nil
	}
	ief, err := net.InterfaceByName(spec)
	if err != nil {
		return nil, fmt.Errorf("找不到网卡 %q: %v", spec, err)
	}
	addrs, err := ief.Addrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok {
			if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLoopback() {
				return v4, nil
			}
		}
	}
	return nil, fmt.Errorf("网卡 %q 没有可用的 IPv4 地址", spec)
}
