package main

// 配置文件加载：用 JSON 文件给所有命令行参数设置默认值，命令行显式参数优先级更高。
// 配置键名与 flag 名完全一致（如 "ping": true, "ping-count": 5, "t": "A,MX"）。
// 这样批量巡检、定时任务可以把常用参数固化到文件里，避免命令行过长。

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// configPathFromArgs 预扫描命令行，找出 -config / --config 的取值。
func configPathFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-config" || a == "--config" {
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		if strings.HasPrefix(a, "-config=") {
			return strings.TrimPrefix(a, "-config=")
		}
		if strings.HasPrefix(a, "--config=") {
			return strings.TrimPrefix(a, "--config=")
		}
	}
	return ""
}

// applyConfig 把 JSON 配置写入尚未解析的 flag 默认值。
func applyConfig(path string, fs *flag.FlagSet) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var cfg map[string]any
	if err := dec.Decode(&cfg); err != nil {
		return fmt.Errorf("解析配置文件失败: %v", err)
	}
	known := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) { known[f.Name] = true })
	for key, raw := range cfg {
		if key == "config" {
			continue
		}
		if !known[key] {
			fmt.Fprintf(os.Stderr, "配置项 %q 不是已知参数，已忽略\n", key)
			continue
		}
		f := fs.Lookup(key)
		if f == nil {
			continue
		}
		var val string
		switch v := raw.(type) {
		case string:
			val = v
		case bool:
			val = fmt.Sprintf("%t", v)
		case json.Number:
			val = v.String()
		case []any:
			parts := make([]string, 0, len(v))
			for _, it := range v {
				parts = append(parts, fmt.Sprint(it))
			}
			val = strings.Join(parts, ",")
		case nil:
			continue
		default:
			val = fmt.Sprint(v)
		}
		if err := f.Value.Set(val); err != nil {
			fmt.Fprintf(os.Stderr, "配置项 %q=%q 无效: %v\n", key, val, err)
		}
	}
	return nil
}
