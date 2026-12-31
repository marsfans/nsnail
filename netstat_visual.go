package main

// 网段归属地分布可视化：把 -netstat 的统计结果渲染成单文件 HTML（内联 CSS 条形图），
// 直观展示国家/省市/运营商占比，便于截图或贴报告。

import (
	"fmt"
	"os"
	"strings"
	"time"
)

func nowString() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

// renderNetStatHTML 生成网段分布 HTML 页面。
func renderNetStatHTML(d *netStatData) string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">\n")
	fmt.Fprintf(&b, "<title>网段归属地分布 - %s</title>\n", htmlEscape(d.Desc))
	b.WriteString(`<style>
*{box-sizing:border-box}
body{font-family:-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:#f5f7fa;color:#1f2937}
.wrap{max-width:920px;margin:0 auto;padding:32px 20px}
h1{font-size:22px;margin:0 0 4px}
.meta{color:#6b7280;font-size:13px;margin-bottom:20px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.card{flex:1 1 150px;background:#fff;border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px rgba(0,0,0,.07)}
.card .num{font-size:22px;font-weight:700;margin-top:4px}
.card .lbl{font-size:12px;color:#6b7280}
.panel{background:#fff;border-radius:10px;padding:18px 20px;box-shadow:0 1px 3px rgba(0,0,0,.07);margin-bottom:16px}
.panel h2{font-size:15px;margin:0 0 14px}
.row{display:flex;align-items:center;gap:10px;margin:7px 0;font-size:13px}
.label{width:200px;flex:none;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{flex:1;height:14px;background:#eef2f7;border-radius:7px;overflow:hidden}
.fill{height:100%;border-radius:7px}
.val{width:110px;flex:none;text-align:right;color:#374151;font-variant-numeric:tabular-nums}
.feature{background:#ecfdf5;border-left:4px solid #10b981;padding:12px 14px;border-radius:6px;font-size:13px;color:#065f46}
.foot{color:#9ca3af;font-size:12px;margin-top:18px}
</style></head><body><div class="wrap">` + "\n")
	gen := d.GeneratedAt
	if gen == "" {
		gen = nowString()
	}
	fmt.Fprintf(&b, "<h1>网段归属地分布</h1><div class=\"meta\">%s · 生成于 %s</div>\n", htmlEscape(d.Desc), htmlEscape(gen))

	unknownPct := 0.0
	if d.Total > 0 {
		unknownPct = float64(d.Unknown) / float64(d.Total) * 100
	}
	b.WriteString("<div class=\"cards\">")
	card := func(lbl, num string) {
		fmt.Fprintf(&b, "<div class=\"card\"><div class=\"lbl\">%s</div><div class=\"num\">%s</div></div>", lbl, num)
	}
	card("采样 IP", fmt.Sprintf("%d", d.Total))
	card("未识别", fmt.Sprintf("%d (%.1f%%)", d.Unknown, unknownPct))
	card("省/市", fmt.Sprintf("%d", len(d.Provinces)))
	card("运营商", fmt.Sprintf("%d", len(d.Operators)))
	card("国家/地区", fmt.Sprintf("%d", len(d.Countries)))
	b.WriteString("</div>\n")

	panel := func(title, color string, items []geoItem) {
		if len(items) == 0 {
			return
		}
		fmt.Fprintf(&b, "<div class=\"panel\"><h2>%s</h2>", title)
		for _, it := range items {
			pct := 0.0
			if d.Total > 0 {
				pct = float64(it.Count) / float64(d.Total) * 100
			}
			key := it.Key
			if strings.TrimSpace(key) == "" || key == "/" {
				key = "(未知)"
			}
			fmt.Fprintf(&b, "<div class=\"row\"><div class=\"label\" title=\"%s\">%s</div><div class=\"track\"><div class=\"fill\" style=\"width:%.2f%%;background:%s\"></div></div><div class=\"val\">%d · %.1f%%</div></div>",
				htmlEscape(key), htmlEscape(key), pct, color, it.Count, pct)
		}
		b.WriteString("</div>\n")
	}
	panel("国家/地区分布", "#3b82f6", d.Countries)
	panel("省市分布", "#10b981", d.Provinces)
	panel("运营商分布", "#f59e0b", d.Operators)

	if d.Feature != "" {
		fmt.Fprintf(&b, "<div class=\"feature\">%s</div>\n", htmlEscape(d.Feature))
	}
	b.WriteString("<div class=\"foot\">由 nsnali 生成</div>\n</div></body></html>\n")
	return b.String()
}

// writeNetStatHTML 生成 HTML 并写入文件（或 stdout）。
func writeNetStatHTML(spec, path string) error {
	d, err := collectNetStat(spec)
	if err != nil {
		return err
	}
	d.GeneratedAt = nowString()
	html := renderNetStatHTML(d)
	if path == "" || path == "-" {
		fmt.Print(html)
		return nil
	}
	if err := os.WriteFile(path, []byte(html), 0o644); err != nil {
		return err
	}
	fmt.Printf("网段分布 HTML 已写入: %s\n", path)
	return nil
}
