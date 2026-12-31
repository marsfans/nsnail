package main

// ASN 路径分析：把路由跟踪的每一跳关联到所属自治系统（ASN），
// 标注路径上发生的运营商切换与国家/地区切换。
// 这是纯 IP 归属地做不到的——归属地只说明"在哪"，ASN 路径说明"怎么过去的"：
//   - 跨运营商跳数：判断是否走了多运营商互联（可能绕路）
//   - 跨境跳数：判断是否出境，以及在哪个 AS 出境
//   - 末端 AS：直接看到目标属于哪家运营商/CDN

import (
	"fmt"
	"net"
	"strings"
)

type asnPathConfig struct {
	enabled bool
	maxHop  int
}

var apcfg asnPathConfig

// asnHop 表示一跳的 ASN 归属信息。
type asnHop struct {
	TTL     int
	IP      string
	AS      string
	Name    string
	Country string
	RIR     string
	Prefix  string
	// 与上一跳相比是否换了 AS / 换了国家
	ASChanged      bool
	CountryChanged bool
}

// appendASNPath 执行路由跟踪 + ASN 关联，把分析结果追加到 line 后返回。
func appendASNPath(line, ip string) string {
	dst := net.ParseIP(ip)
	if dst == nil || dst.To4() == nil {
		return line + fmt.Sprintf("\n  ASN路径:\t仅支持 IPv4，跳过 %s", ip)
	}

	// 临时把跳数上限设为 asnpath 专用值
	origMax := tcfg.maxHop
	if apcfg.maxHop > 0 {
		tcfg.maxHop = apcfg.maxHop
	}
	hops, err := traceHops(dst)
	tcfg.maxHop = origMax
	if err != nil {
		return line + fmt.Sprintf("\n  ASN路径:\t%v", err)
	}

	var b strings.Builder
	b.WriteString(line)
	fmt.Fprintf(&b, "\n  ASN路径 to %s:", ip)

	var analyzed []asnHop
	var prevAS, prevCountry string
	for _, h := range hops {
		if h.IP == nil {
			continue // 无响应的跳不参与 ASN 分析
		}
		ah := asnHop{TTL: h.TTL, IP: h.IP.String()}
		if info := lookupASN(ah.IP); info != nil {
			ah.AS = info.AS
			ah.Name = info.Name
			ah.Country = info.Country
			ah.RIR = info.RIR
			ah.Prefix = info.Prefix
			ah.ASChanged = prevAS != "" && prevAS != ah.AS
			ah.CountryChanged = prevCountry != "" && prevCountry != ah.Country
			prevAS, prevCountry = ah.AS, ah.Country
		}
		analyzed = append(analyzed, ah)
	}

	// 输出逐跳
	for _, ah := range analyzed {
		mark := " "
		if ah.ASChanged {
			mark = "*"
		}
		asDesc := ah.AS
		if ah.Name != "" {
			asDesc += " " + ah.Name
		}
		if asDesc == "" {
			asDesc = "(无 ASN 数据)"
		}
		fmt.Fprintf(&b, "\n    %2d%s %-15s %-28s [%s]", ah.TTL, mark, ah.IP, truncate(asDesc, 28), ah.Country)
	}

	// 汇总统计
	b.WriteString("\n")
	asSet := map[string]bool{}
	countrySet := map[string]bool{}
	var last *asnHop
	asSwitches := 0
	countrySwitches := 0
	for i := range analyzed {
		ah := analyzed[i]
		if ah.AS != "" {
			asSet[ah.AS] = true
		}
		if ah.Country != "" {
			countrySet[ah.Country] = true
		}
		if ah.ASChanged {
			asSwitches++
		}
		if ah.CountryChanged {
			countrySwitches++
		}
		last = &analyzed[i]
	}
	fmt.Fprintf(&b, "    统计:\t%d 跳可分析, %d 个自治系统, %d 次运营商切换, %d 次国家切换",
		len(analyzed), len(asSet), asSwitches, countrySwitches)
	if len(countrySet) > 1 {
		var cs []string
		for c := range countrySet {
			cs = append(cs, c)
		}
		fmt.Fprintf(&b, "\n    途经地区: %s", strings.Join(cs, " → "))
	}
	if last != nil && last.AS != "" {
		fmt.Fprintf(&b, "\n    末端 AS:   %s %s", last.AS, last.Name)
	}
	return b.String()
}

// truncate 截断字符串到指定长度，超长加省略号。
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
