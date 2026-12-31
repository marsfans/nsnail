package main

// IP 段归属地分布统计：对一个网段做"地理画像"，统计各省市/运营商的 IP 占比。
// 这是 nali 归属地能力的网段级延伸——单看一个 IP 只知道在哪，
// 看一个 /16 的分布就能知道这个网段是集中在某地还是全球分散（CDN 特征）。
// 文本输出由 renderNetStatText 渲染，HTML 可视化见 netstat_visual.go。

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

// netstatHTMLPath 是 -netstat-html 指定的输出路径（"-" 表示 stdout）。
var netstatHTMLPath string

// geoItem 记录一个归属地条目的统计。
type geoItem struct {
	Key   string
	Count int
}

// netStatData 是网段统计的结构化结果，供文本/HTML/JSON 复用。
type netStatData struct {
	Desc        string
	GeneratedAt string
	Total       int
	Unknown     int
	Countries   []geoItem
	Provinces   []geoItem
	Operators   []geoItem
	Feature     string
}

// collectNetStat 展开目标并统计归属地分布。
func collectNetStat(spec string) (*netStatData, error) {
	hosts, desc, err := expandStatTargets(spec)
	if err != nil {
		return nil, fmt.Errorf("目标解析错误: %v", err)
	}
	if len(hosts) == 0 {
		return nil, fmt.Errorf("未展开出任何 IP")
	}

	provinceCount := map[string]int{}
	operatorCount := map[string]int{}
	countryCount := map[string]int{}
	unknown := 0

	for _, ip := range hosts {
		r := region(ip)
		if r == "未知" || r == "未加载IP库" {
			unknown++
			continue
		}
		parts := strings.Fields(r)
		if len(parts) == 0 {
			unknown++
			continue
		}
		country := parts[0]
		province := ""
		city := ""
		operator := ""
		if len(parts) >= 2 {
			province = parts[1]
		}
		if len(parts) >= 3 {
			city = parts[2]
		}
		if len(parts) >= 4 {
			operator = parts[3]
		}
		provinceCount[province+"/"+city]++
		operatorCount[operator]++
		countryCount[country]++
	}

	d := &netStatData{
		Desc:      desc,
		Total:     len(hosts),
		Unknown:   unknown,
		Countries: topItems(countryCount, nscfg.topN),
		Provinces: topItems(provinceCount, nscfg.topN),
		Operators: topItems(operatorCount, nscfg.topN),
	}
	if len(countryCount) > 3 {
		d.Feature = fmt.Sprintf("分布跨越 %d 个国家/地区，典型 CDN 或 Anycast 特征", len(countryCount))
	} else if len(operatorCount) > 2 {
		d.Feature = fmt.Sprintf("跨 %d 个运营商，典型 ISP 骨干网段", len(operatorCount))
	}
	return d, nil
}

// netStat 对网段做归属地分布统计，返回多行文本。
func netStat(spec string) string {
	d, err := collectNetStat(spec)
	if err != nil {
		return fmt.Sprintf("  网段统计:\t%v", err)
	}
	return renderNetStatText(d)
}

// renderNetStatText 渲染文本版网段统计。
func renderNetStatText(d *netStatData) string {
	var b strings.Builder
	fmt.Fprintf(&b, "  网段统计:\t%s", d.Desc)
	fmt.Fprintf(&b, "\n    采样:       %d 个 IP", d.Total)
	if d.Unknown > 0 {
		fmt.Fprintf(&b, "\n    未识别:     %d 个 (%.1f%%)", d.Unknown, float64(d.Unknown)/float64(d.Total)*100)
	}
	fmt.Fprintf(&b, "\n    覆盖地区:   %d 个省/市, %d 个运营商, %d 个国家/地区",
		len(d.Provinces), len(d.Operators), len(d.Countries))

	writeDist := func(title string, items []geoItem) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n    %s:", title)
		for _, it := range items {
			fmt.Fprintf(&b, "\n      %-20s %5d  %5.1f%%", it.Key, it.Count, float64(it.Count)/float64(d.Total)*100)
		}
	}
	writeDist("国家分布", d.Countries)
	writeDist("省市分布", d.Provinces)
	writeDist("运营商分布", d.Operators)
	if d.Feature != "" {
		fmt.Fprintf(&b, "\n    特征:       %s", d.Feature)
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
