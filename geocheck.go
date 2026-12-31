package main

// 多源 IP 归属地交叉校验：把本地 ip2region 结果与 ip-api.com、ipinfo.io 两个在线源对比，
// 发现归属地库过期、Anycast 节点定位差异或本地库缺失。在线源不可用时降级为仅本地结果。

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type geoCheckConfig struct {
	enabled bool
	timeout time.Duration
}

var gccfg geoCheckConfig

type regionParts struct {
	Country  string
	Province string
	City     string
	Operator string
	Code     string
}

// splitRegion 把 ip2region 的 "国家 省 市 运营商 代码" 字符串拆成字段。
func splitRegion(r string) regionParts {
	parts := strings.Fields(r)
	rp := regionParts{}
	if len(parts) > 0 {
		rp.Country = parts[0]
	}
	if len(parts) > 1 {
		rp.Province = parts[1]
	}
	if len(parts) > 2 {
		rp.City = parts[2]
	}
	if len(parts) > 3 {
		rp.Operator = parts[3]
	}
	if len(parts) > 4 {
		rp.Code = parts[len(parts)-1]
	}
	// 仅当末尾是 2~3 位字母代码时才当作国家代码
	if rp.Code != "" {
		ok := len(rp.Code) == 2 || len(rp.Code) == 3
		for _, c := range rp.Code {
			if c < 'A' || c > 'Z' {
				ok = false
				break
			}
		}
		if !ok {
			rp.Code = ""
		}
	}
	return rp
}

type ipAPIResult struct {
	Status      string `json:"status"`
	Message     string `json:"message"`
	Country     string `json:"country"`
	CountryCode string `json:"countryCode"`
	RegionName  string `json:"regionName"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	AS          string `json:"as"`
	Org         string `json:"org"`
}

type ipinfoResult struct {
	IP       string `json:"ip"`
	City     string `json:"city"`
	Region   string `json:"region"`
	Country  string `json:"country"`
	Org      string `json:"org"`
	Timezone string `json:"timezone"`
}

func fetchJSON(url string, timeout time.Duration, dst any) error {
	client := bwHTTPClient(timeout)
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

// geoCheckProbe 对 IP 做多源归属地对比。
func geoCheckProbe(target string) string {
	ip := target
	if net.ParseIP(target) == nil {
		ips := resolveA(target)
		if len(ips) == 0 {
			return fmt.Sprintf("  归属地校验:\t无法解析域名 %s 的 A 记录", target)
		}
		ip = ips[0]
	}
	local := region(ip)
	rp := splitRegion(local)

	var b strings.Builder
	fmt.Fprintf(&b, "  归属地交叉校验:\t%s", ip)
	fmt.Fprintf(&b, "\n    本地 ip2region:  %s  [国家代码 %s]", local, orDash(rp.Code))

	var api *ipAPIResult
	if err := fetchJSON("http://ip-api.com/json/"+ip+"?fields=status,message,country,countryCode,regionName,city,isp,as,org&lang=zh-CN", gccfg.timeout, &api); err != nil {
		fmt.Fprintf(&b, "\n    ip-api.com:      查询失败 (%v)", err)
		api = nil
	} else if api.Status != "success" {
		fmt.Fprintf(&b, "\n    ip-api.com:      查询失败 (%s)", api.Message)
		api = nil
	} else {
		fmt.Fprintf(&b, "\n    ip-api.com:      %s / %s / %s / %s  [%s]",
			orDash(api.Country), orDash(api.RegionName), orDash(api.City), orDash(api.ISP), orDash(api.CountryCode))
	}

	var info *ipinfoResult
	if err := fetchJSON("https://ipinfo.io/"+ip+"/json", gccfg.timeout, &info); err != nil {
		fmt.Fprintf(&b, "\n    ipinfo.io:       查询失败 (%v)", err)
		info = nil
	} else if info.Country == "" {
		fmt.Fprintf(&b, "\n    ipinfo.io:       无数据")
		info = nil
	} else {
		fmt.Fprintf(&b, "\n    ipinfo.io:       %s / %s / %s / %s  [%s]",
			orDash(info.Country), orDash(info.Region), orDash(info.City), orDash(info.Org), orDash(info.Country))
	}

	// 国家一致性判断（以本地国家代码为基准）
	var codes []string
	if rp.Code != "" {
		codes = append(codes, rp.Code)
	}
	if api != nil && api.CountryCode != "" {
		codes = append(codes, api.CountryCode)
	}
	if info != nil && info.Country != "" {
		codes = append(codes, info.Country)
	}
	if len(codes) >= 2 {
		consistent := true
		for _, c := range codes[1:] {
			if !strings.EqualFold(c, codes[0]) {
				consistent = false
			}
		}
		if consistent {
			fmt.Fprintf(&b, "\n    一致性:         国家一致 (%s) ✓", strings.Join(codes, " = "))
		} else {
			fmt.Fprintf(&b, "\n    一致性:         国家不一致 (%s) ⚠ 本地库可能过期或目标为 Anycast 节点", strings.Join(codes, " vs "))
		}
	} else {
		fmt.Fprintf(&b, "\n    一致性:         在线源不可用，无法交叉校验（仅本地结果）")
	}
	return b.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
