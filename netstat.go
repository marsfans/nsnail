package main

// IP 段归属地分布统计：对一个网段做"地理画像"，统计各省市/运营商的 IP 占比。
// 这是 nali 归属地能力的网段级延伸——单看一个 IP 只知道在哪，
// 看一个 /16 的分布就能知道这个网段是集中在某地还是全球分散（CDN 特征）。

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

type netStatConfig struct {
	enabled  bool
	maxHosts int
	topN     int
}

var nscfg netStatConfig

// geoItem 记录一个归属地条目的统计。
type geoItem struct {
	Key   string
	Count int
}

// netStat 对网段做归属地分布统计，返回多行文本。
func netStat(spec string) string {
	hosts, desc, err := expandStatTargets(spec)
	if err != nil {
		return fmt.Sprintf("  网段统计:\t目标解析错误: %v", err)
	}
	if len(hosts) == 0 {
		return "  网段统计:\t未展开出任何 IP"
	}

	// 按归属地聚合
	provinceCount := map[string]int{}
	operatorCount := map[string]int{}
	countryCount := map[string]int{}
	regionCount := map[string]int{}
	unknown := 0

	for _, ip := range hosts {
		r := region(ip)
		if r == "未知" || r == "未加载IP库" {
			unknown++
			continue
		}
		parts := strings.Fields(r) // 形如 "中国 江苏省 南京市 电信 CN"
		if len(parts) == 0 {
			unknown++
			continue
		}
		// 归属地字段布局：国家 省 市 运营商 代码（部分库缺字段）
		country := parts[0]
		province := ""
		city := ""
		operator := ""
		code := ""
		if len(parts) >= 2 {
			province = parts[1]
		}
		if len(parts) >= 3 {
			city = parts[2]
		}
		if len(parts) >= 4 {
			operator = parts[3]
		}
		if len(parts) >= 5 {
			code = parts[4]
		}
		provinceCount[province+"/"+city]++
		operatorCount[operator]++
		countryCount[country]++
		regionCount[country+" "+province]++
		_ = code
	}

	total := len(hosts)
	var b strings.Builder
	fmt.Fprintf(&b, "  网段统计:\t%s", desc)
	fmt.Fprintf(&b, "\n    采样:       %d 个 IP", total)
	if unknown > 0 {
		fmt.Fprintf(&b, "\n    未识别:     %d 个 (%.1f%%)", unknown, float64(unknown)/float64(total)*100)
	}
	fmt.Fprintf(&b, "\n    覆盖地区:   %d 个省/市, %d 个运营商, %d 个国家/地区",
		len(provinceCount), len(operatorCount), len(countryCount))

	if len(countryCount) > 0 {
		fmt.Fprintf(&b, "\n    国家分布:")
		for _, it := range topItems(countryCount, nscfg.topN) {
			fmt.Fprintf(&b, "\n      %-14s %5d  %5.1f%%", it.Key, it.Count, float64(it.Count)/float64(total)*100)
		}
	}
	if len(provinceCount) > 0 {
		fmt.Fprintf(&b, "\n    省市分布:")
		for _, it := range topItems(provinceCount, nscfg.topN) {
			fmt.Fprintf(&b, "\n      %-20s %5d  %5.1f%%", it.Key, it.Count, float64(it.Count)/float64(total)*100)
		}
	}
	if len(operatorCount) > 0 {
		fmt.Fprintf(&b, "\n    运营商分布:")
		for _, it := range topItems(operatorCount, nscfg.topN) {
			fmt.Fprintf(&b, "\n      %-14s %5d  %5.1f%%", it.Key, it.Count, float64(it.Count)/float64(total)*100)
		}
	}
	// 特征判断
	if len(countryCount) > 3 {
		fmt.Fprintf(&b, "\n    特征:       分布跨越 %d 个国家/地区，典型 CDN 或 Anycast 特征", len(countryCount))
	} else if len(operatorCount) > 2 {
		fmt.Fprintf(&b, "\n    特征:       跨 %d 个运营商，典型 ISP 骨干网段", len(operatorCount))
	}
	return b.String()
}

// topItems 把计数 map 转成按数量降序的切片，取前 n 项。
func topItems(m map[string]int, n int) []geoItem {
	items := make([]geoItem, 0, len(m))
	for k, v := range m {
		items = append(items, geoItem{Key: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Key < items[j].Key
	})
	if n > 0 && len(items) > n {
		items = items[:n]
	}
	return items
}

// expandStatTargets 展开统计目标：支持 CIDR、范围、ASN、单 IP。
func expandStatTargets(spec string) ([]string, string, error) {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(strings.ToUpper(spec), "AS") {
		hosts, prefixes, err := hostsFromASN(spec[2:], nscfg.maxHosts)
		return hosts, fmt.Sprintf("ASN AS%s (%d 网段)", spec[2:], prefixes), err
	}
	if strings.Contains(spec, "/") {
		hosts, err := hostsFromCIDR(spec, nscfg.maxHosts)
		return hosts, "CIDR " + spec, err
	}
	if strings.Contains(spec, "-") {
		hosts, err := hostsFromRange(spec, nscfg.maxHosts)
		return hosts, "范围 " + spec, err
	}
	if net.ParseIP(spec) != nil {
		return []string{spec}, "主机 " + spec, nil
	}
	return nil, "", fmt.Errorf("无法识别目标: %s（支持 IP / CIDR / 范围 / ASN）", spec)
}
