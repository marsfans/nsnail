package main

// RDAP（Registration Data Access Protocol，RFC 7483/7484）：
// WHOIS 的现代 JSON 替代协议。先从 IANA 引导文件查目标 TLD / IP 段对应的权威 RDAP 服务器
// （本地缓存 7 天），再查询注册商、生命周期事件、状态与名称服务器；支持域名和 IP。

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type rdapConfig struct {
	enabled bool
	server  string
	timeout time.Duration
}

var rdapcfg rdapConfig

type ianaBootstrap struct {
	Version  string       `json:"version"`
	Services [][][]string `json:"services"`
}

type rdapEntity struct {
	Handle     string       `json:"handle"`
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

type rdapEvent struct {
	Action string `json:"eventAction"`
	Date   string `json:"eventDate"`
}

type rdapObject struct {
	ObjectClassName string       `json:"objectClassName"`
	LDHName         string       `json:"ldhName"`
	Handle          string       `json:"handle"`
	Name            string       `json:"name"`
	Country         string       `json:"country"`
	StartAddress    string       `json:"startAddress"`
	EndAddress      string       `json:"endAddress"`
	Status          []string     `json:"status"`
	Events          []rdapEvent  `json:"events"`
	Entities        []rdapEntity `json:"entities"`
	Nameservers     []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
}

// fetchBootstrap 读取并缓存 IANA 引导文件（dns / ipv4 / ipv6）。
func fetchBootstrap(kind string) (*ianaBootstrap, error) {
	cache := filepath.Join(dataDir(), "rdap_"+kind+".json")
	url := "https://data.iana.org/rdap/" + kind + ".json"
	var data []byte
	if fi, err := os.Stat(cache); err == nil && time.Since(fi.ModTime()) < 7*24*time.Hour {
		data, _ = os.ReadFile(cache)
	}
	if len(data) == 0 {
		client := bwHTTPClient(rdapcfg.timeout + 3*time.Second)
		resp, err := client.Get(url)
		if err != nil {
			return nil, fmt.Errorf("下载 %s 引导文件失败: %v", kind, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("引导文件 HTTP %d", resp.StatusCode)
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			return nil, err
		}
		_ = os.MkdirAll(filepath.Dir(cache), 0o755)
		_ = os.WriteFile(cache, data, 0o644)
	}
	var boot ianaBootstrap
	if err := json.Unmarshal(data, &boot); err != nil {
		return nil, fmt.Errorf("解析引导文件失败: %v", err)
	}
	return &boot, nil
}

// rdapDNSServer 从 dns 引导表中找 TLD 对应的 RDAP 服务器。
func rdapDNSServer(tld string) (string, error) {
	boot, err := fetchBootstrap("dns")
	if err != nil {
		return "", err
	}
	tld = strings.ToLower(strings.TrimPrefix(tld, "."))
	for _, svc := range boot.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		for _, k := range svc[0] {
			if strings.EqualFold(strings.TrimPrefix(k, "."), tld) {
				return strings.TrimSuffix(svc[1][0], "/"), nil
			}
		}
	}
	return "", fmt.Errorf("引导文件中未找到 TLD %q 对应的 RDAP 服务器", tld)
}

// rdapIPServer 在 ipv4/ipv6 引导表中按最长前缀匹配找到 IP 对应的 RDAP 服务器。
func rdapIPServer(ip net.IP) (string, error) {
	kind := "ipv4"
	if ip.To4() == nil {
		kind = "ipv6"
	}
	boot, err := fetchBootstrap(kind)
	if err != nil {
		return "", err
	}
	bestBits, bestURL := -1, ""
	for _, svc := range boot.Services {
		if len(svc) < 2 || len(svc[1]) == 0 {
			continue
		}
		for _, cidr := range svc[0] {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil {
				continue
			}
			if ipnet.Contains(ip) {
				bits, _ := ipnet.Mask.Size()
				if bits > bestBits {
					bestBits, bestURL = bits, strings.TrimSuffix(svc[1][0], "/")
				}
			}
		}
	}
	if bestURL == "" {
		return "", fmt.Errorf("未找到 %s 对应的 RDAP 服务器", ip)
	}
	return bestURL, nil
}

// vcardName 从 RDAP entities 的 vcardArray 中提取名称。
func vcardName(e rdapEntity) string {
	if len(e.VCardArray) >= 2 {
		if items, ok := e.VCardArray[1].([]any); ok {
			for _, it := range items {
				fields, ok := it.([]any)
				if !ok || len(fields) < 4 {
					continue
				}
				prop, _ := fields[0].(string)
				if prop == "fn" || prop == "org" {
					if v := fmt.Sprint(fields[3]); v != "" && v != "<nil>" {
						return v
					}
				}
			}
		}
	}
	if e.Handle != "" {
		return e.Handle
	}
	for _, sub := range e.Entities {
		if n := vcardName(sub); n != "" {
			return n
		}
	}
	return ""
}

// rdapFetch 查询指定 URL 并解析为 rdapObject。
func rdapFetch(rawURL string) (*rdapObject, error) {
	client := bwHTTPClient(rdapcfg.timeout)
	resp, err := client.Get(rawURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var obj rdapObject
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("解析 RDAP JSON 失败: %v", err)
	}
	return &obj, nil
}

// rdapProbe 查询域名或 IP 的 RDAP 信息，返回多行文本。
func rdapProbe(target string) string {
	var b strings.Builder
	var endpoint string
	if rdapcfg.server != "" {
		endpoint = strings.TrimSuffix(rdapcfg.server, "/")
	} else {
		var err error
		if ip := net.ParseIP(target); ip != nil {
			endpoint, err = rdapIPServer(ip)
		} else {
			parts := strings.Split(strings.TrimSuffix(target, "."), ".")
			endpoint, err = rdapDNSServer(parts[len(parts)-1])
		}
		if err != nil {
			return fmt.Sprintf("  RDAP:\t%v", err)
		}
	}

	var queryURL string
	if ip := net.ParseIP(target); ip != nil {
		queryURL = endpoint + "/ip/" + ip.String()
	} else {
		queryURL = endpoint + "/domain/" + strings.TrimSuffix(target, ".")
	}
	obj, err := rdapFetch(queryURL)
	if err != nil {
		return fmt.Sprintf("  RDAP:\t查询 %s 失败: %v", queryURL, err)
	}
	fmt.Fprintf(&b, "  RDAP %s:", target)
	if obj.LDHName != "" {
		fmt.Fprintf(&b, "\n    对象:     %s", obj.LDHName)
	} else if obj.Name != "" {
		fmt.Fprintf(&b, "\n    名称:     %s", obj.Name)
	}
	if obj.StartAddress != "" && obj.EndAddress != "" {
		fmt.Fprintf(&b, "\n    网段:     %s - %s", obj.StartAddress, obj.EndAddress)
	}
	if obj.Country != "" {
		fmt.Fprintf(&b, "\n    国家/地区: %s", obj.Country)
	}
	if obj.Handle != "" {
		fmt.Fprintf(&b, "\n    Handle:   %s", obj.Handle)
	}
	for _, e := range obj.Entities {
		name := vcardName(e)
		if name == "" {
			continue
		}
		fmt.Fprintf(&b, "\n    %-10s %s", strings.Join(e.Roles, "/")+":", name)
	}
	for _, ev := range obj.Events {
		if short := rdapEventLabel(ev.Action); short != "" {
			date := ev.Date
			if len(date) >= 10 {
				date = date[:10]
			}
			fmt.Fprintf(&b, "\n    %-10s %s", short+":", date)
		}
	}
	if len(obj.Status) > 0 {
		fmt.Fprintf(&b, "\n    状态:     %s", strings.Join(obj.Status, ", "))
	}
	if len(obj.Nameservers) > 0 {
		var ns []string
		for _, n := range obj.Nameservers {
			if n.LDHName != "" {
				ns = append(ns, strings.TrimSuffix(n.LDHName, "."))
			}
		}
		fmt.Fprintf(&b, "\n    名称服务器: %s", strings.Join(ns, ", "))
	}
	return b.String()
}

func rdapEventLabel(action string) string {
	switch strings.ToLower(action) {
	case "registration":
		return "注册"
	case "expiration":
		return "到期"
	case "last changed", "last update of rdap database":
		return "更新"
	case "transfer":
		return "转移"
	default:
		return ""
	}
}
