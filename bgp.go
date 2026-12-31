package main

// BGP 视角查询：通过 RIPEstat 公共 API 获取前缀的宣告状态、起源 AS、RIS 对等体可见性
// 与部分 BGP 路由的 AS_PATH，与 -asnpath（实际 traceroute 路径）互补：
// 一个看"路由表怎么宣告"，一个看"数据包实际怎么走"。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type bgpConfig struct {
	enabled bool
	routes  bool
	timeout time.Duration
}

var bgpcfg bgpConfig

// ripestatGet 请求 RIPEstat 数据接口并返回 data 字段原始 JSON。
func ripestatGet(name, resource string, timeout time.Duration) (json.RawMessage, error) {
	u := fmt.Sprintf("https://stat.ripe.net/data/%s/data.json?resource=%s", name, resource)
	client := bwHTTPClient(timeout)
	resp, err := client.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Status string          `json:"status"`
		Data   json.RawMessage `json:"data"`
		Msg    [][]string      `json:"messages"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return nil, fmt.Errorf("解析响应失败: %v", err)
	}
	if wrap.Status != "" && wrap.Status != "ok" {
		msg := ""
		if len(wrap.Msg) > 0 && len(wrap.Msg[0]) > 1 {
			msg = wrap.Msg[0][1]
		}
		return nil, fmt.Errorf("RIPEstat 返回 %s: %s", wrap.Status, msg)
	}
	return wrap.Data, nil
}

// bgpProbe 查询目标（IP / 前缀 / ASN）的 BGP 信息，返回多行文本。
func bgpProbe(target string) string {
	res := bgpResource(target)
	isASN := strings.HasPrefix(strings.ToUpper(res), "AS")

	var b strings.Builder
	fmt.Fprintf(&b, "  BGP 信息:\t%s", res)

	if isASN {
		if data, err := ripestatGet("as-overview", res, bgpcfg.timeout); err != nil {
			fmt.Fprintf(&b, "\n    as-overview 查询失败: %v", err)
		} else {
			var ov struct {
				Holder    string `json:"holder"`
				Announced bool   `json:"announced"`
				Block     struct {
					Resource string `json:"resource"`
					Desc     string `json:"desc"`
				} `json:"block"`
			}
			if err := json.Unmarshal(data, &ov); err == nil {
				fmt.Fprintf(&b, "\n    持有者:     %s", ov.Holder)
				fmt.Fprintf(&b, "\n    已宣告:     %v", ov.Announced)
				if ov.Block.Resource != "" {
					fmt.Fprintf(&b, "\n    分配区间:   AS%s (%s)", ov.Block.Resource, ov.Block.Desc)
				}
			}
		}
		if data, err := ripestatGet("announced-prefixes", res, bgpcfg.timeout); err != nil {
			fmt.Fprintf(&b, "\n    announced-prefixes 查询失败: %v", err)
		} else {
			var ap struct {
				Prefixes []struct {
					Prefix string `json:"prefix"`
				} `json:"prefixes"`
			}
			if err := json.Unmarshal(data, &ap); err == nil {
				fmt.Fprintf(&b, "\n    宣告前缀:   %d 个", len(ap.Prefixes))
				limit := 8
				for i, p := range ap.Prefixes {
					if i >= limit {
						fmt.Fprintf(&b, "\n      ... 其余 %d 个已省略", len(ap.Prefixes)-limit)
						break
					}
					fmt.Fprintf(&b, "\n      %s", p.Prefix)
				}
			}
		}
		return b.String()
	}

	// prefix-overview（IP / 前缀）
	if data, err := ripestatGet("prefix-overview", res, bgpcfg.timeout); err != nil {
		fmt.Fprintf(&b, "\n    prefix-overview 查询失败: %v", err)
	} else {
		var po struct {
			Resource string `json:"resource"`
			ASNs     []struct {
				ASN         int    `json:"asn"`
				Holder      string `json:"holder"`
				Description string `json:"description"`
			} `json:"asns"`
			Announced bool `json:"announced"`
		}
		if err := json.Unmarshal(data, &po); err == nil {
			if po.Resource != "" {
				fmt.Fprintf(&b, "\n    资源:       %s", po.Resource)
			}
			fmt.Fprintf(&b, "\n    宣告状态:   %v", po.Announced)
			for _, a := range po.ASNs {
				desc := a.Holder
				if a.Description != "" {
					desc = a.Description
				}
				fmt.Fprintf(&b, "\n    相关 AS:    AS%d %s", a.ASN, desc)
			}
		}
	}

	// routing-status（可见性 / 起源 / 首末次观测 / 更粗更细前缀）
	if data, err := ripestatGet("routing-status", res, bgpcfg.timeout); err != nil {
		fmt.Fprintf(&b, "\n    routing-status 查询失败: %v", err)
	} else {
		var rs struct {
			Origins []struct {
				Origin int `json:"origin"`
			} `json:"origins"`
			Visibility struct {
				V4 struct {
					Seeing int `json:"ris_peers_seeing"`
					Total  int `json:"total_ris_peers"`
				} `json:"v4"`
				V6 struct {
					Seeing int `json:"ris_peers_seeing"`
					Total  int `json:"total_ris_peers"`
				} `json:"v6"`
			} `json:"visibility"`
			FirstSeen struct {
				Time string `json:"time"`
			} `json:"first_seen"`
			LastSeen struct {
				Time string `json:"time"`
			} `json:"last_seen"`
			LessSpecifics []struct {
				Prefix string `json:"prefix"`
				Origin int    `json:"origin"`
			} `json:"less_specifics"`
			MoreSpecifics []struct {
				Prefix string `json:"prefix"`
				Origin int    `json:"origin"`
			} `json:"more_specifics"`
		}
		if err := json.Unmarshal(data, &rs); err == nil {
			for _, o := range rs.Origins {
				fmt.Fprintf(&b, "\n    起源 AS:    AS%d", o.Origin)
			}
			v4, v6 := rs.Visibility.V4, rs.Visibility.V6
			if v4.Total > 0 {
				fmt.Fprintf(&b, "\n    IPv4 可见性: %.1f%% (%d/%d RIS peers)",
					float64(v4.Seeing)/float64(v4.Total)*100, v4.Seeing, v4.Total)
			}
			if v6.Total > 0 {
				fmt.Fprintf(&b, "\n    IPv6 可见性: %.1f%% (%d/%d RIS peers)",
					float64(v6.Seeing)/float64(v6.Total)*100, v6.Seeing, v6.Total)
			}
			if rs.FirstSeen.Time != "" {
				fmt.Fprintf(&b, "\n    首次发现:   %s", rs.FirstSeen.Time)
			}
			if rs.LastSeen.Time != "" {
				fmt.Fprintf(&b, "\n    最近发现:   %s", rs.LastSeen.Time)
			}
			if len(rs.LessSpecifics) > 0 {
				fmt.Fprintf(&b, "\n    更粗前缀:   %d 个（如 %s via AS%d）",
					len(rs.LessSpecifics), rs.LessSpecifics[0].Prefix, rs.LessSpecifics[0].Origin)
			}
			if len(rs.MoreSpecifics) > 0 {
				fmt.Fprintf(&b, "\n    更细前缀:   %d 个（如 %s via AS%d）",
					len(rs.MoreSpecifics), rs.MoreSpecifics[0].Prefix, rs.MoreSpecifics[0].Origin)
			}
		}
	}

	// 可选：BGP 路由表条目
	if bgpcfg.routes {
		if data, err := ripestatGet("bgp-state", res, bgpcfg.timeout+5*time.Second); err != nil {
			fmt.Fprintf(&b, "\n    bgp-state 查询失败: %v", err)
		} else {
			var bs struct {
				BGPState []struct {
					SourceID string `json:"source_id"`
					Path     []int  `json:"path"`
					NextHop  string `json:"next_hop"`
				} `json:"bgp_state"`
			}
			if err := json.Unmarshal(data, &bs); err == nil {
				fmt.Fprintf(&b, "\n    BGP 路由:   %d 条（来自 RIS 采集器）", len(bs.BGPState))
				shown := 0
				for _, st := range bs.BGPState {
					if shown >= 5 {
						break
					}
					parts := make([]string, 0, len(st.Path))
					for _, as := range st.Path {
						parts = append(parts, fmt.Sprintf("AS%d", as))
					}
					nh := ""
					if st.NextHop != "" {
						nh = " next_hop=" + st.NextHop
					}
					fmt.Fprintf(&b, "\n      %-8s %s%s", st.SourceID, strings.Join(parts, " "), nh)
					shown++
				}
				if len(bs.BGPState) > shown {
					fmt.Fprintf(&b, "\n      ... 其余 %d 条已省略", len(bs.BGPState)-shown)
				}
			}
		}
	}
	return b.String()
}

// parseASNNumber 校验纯数字 ASN（不带 AS 前缀），必须整串都是数字。
func parseASNNumber(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("不是有效 ASN")
	}
	return n, nil
}

// bgpResource 把目标规范化为 RIPEstat 可接受的 resource（ASN / IP / 前缀）。
func bgpResource(target string) string {
	t := strings.TrimSpace(target)
	if strings.HasPrefix(strings.ToUpper(t), "AS") {
		rest := strings.TrimPrefix(strings.ToUpper(t), "AS")
		if _, err := parseASNNumber(rest); err == nil {
			return "AS" + rest
		}
		return t
	}
	if _, err := parseASNNumber(t); err == nil {
		return "AS" + t
	}
	return t
}
