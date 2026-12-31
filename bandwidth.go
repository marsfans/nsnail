package main

// TCP/HTTP 吞吐测速：定位"延迟低但传输慢"的单流限速、拥塞与带宽瓶颈。
// 客户端从目标拉取指定字节数，先测单流再做多流并发聚合，输出 Mbps 与 MB/s。
// 兼容三种服务端：
//   1. nsnali 内置测速端点 /__nsnali/down?bytes=N 与 /__nsnali/up（加 -bw-server 启动）
//   2. Cloudflare 公共测速端点 /__down?bytes=N 与 /__up
//   3. 任意普通 HTTP/HTTPS 服务（读取响应体前 N 字节，若响应体过小会给出提示）

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type bwConfig struct {
	enabled bool
	bytes   int64 // 总下载目标字节
	streams int
	timeout time.Duration
	port    int
	upload  bool
	server  bool
	listen  string
}

var bwcfg bwConfig

// bwInfo 是结构化输出里的带宽信息。
type bwInfo struct {
	DownMbps   float64 `json:"down_mbps"`
	SingleMbps float64 `json:"single_mbps"`
	Streams    int     `json:"streams"`
	Bytes      int64   `json:"bytes"`
	UpMbps     float64 `json:"up_mbps,omitempty"`
}

func bwHTTPClient(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout, LocalAddr: localTCPAddr(nil)}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:         d.DialContext,
			TLSHandshakeTimeout: timeout,
			MaxIdleConnsPerHost: 64,
			DisableCompression:  true,
		},
	}
}

// runBWServer 启动内置测速服务端（阻塞）。
func runBWServer() {
	addr := bwcfg.listen
	if addr == "" {
		addr = "0.0.0.0:8080"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/__nsnali/down", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
		if err != nil || n <= 0 {
			n = 8 << 20
		}
		if n > 256<<20 {
			n = 256 << 20
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 64<<10)
		for n > 0 {
			sz := int64(len(chunk))
			if sz > n {
				sz = n
			}
			if _, err := w.Write(chunk[:sz]); err != nil {
				return
			}
			n -= sz
		}
	})
	mux.HandleFunc("/__nsnali/up", func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int64{"bytes": n})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "nsnali bandwidth server: /__nsnali/down?bytes=N , /__nsnali/up")
	})
	fmt.Printf("nsnali 测速服务端已启动: http://%s\n", addr)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "测速服务端退出: %v\n", err)
	}
}

// bwBaseURLs 根据目标推导候选 base URL。
func bwBaseURLs(target string) []string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return []string{strings.TrimSuffix(target, "/")}
	}
	host := target
	if bwcfg.port > 0 && !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, strconv.Itoa(bwcfg.port))
	}
	if strings.Contains(host, ":") {
		_, p, _ := net.SplitHostPort(host)
		scheme := "http"
		if p == "443" {
			scheme = "https"
		}
		return []string{scheme + "://" + host}
	}
	return []string{"https://" + host, "http://" + host}
}

// bwDownload 在指定 base 上尝试拉取一次指定字节数，返回路径类型、实际字节、耗时、状态与错误。
func bwDownload(client *http.Client, base string, size int64) (string, int64, time.Duration, int, string, error) {
	paths := []struct {
		path string
		kind string
	}{
		{fmt.Sprintf("/__nsnali/down?bytes=%d", size), "nsnali"},
		{fmt.Sprintf("/__down?bytes=%d", size), "cloudflare"},
		{"/", "http"},
	}
	var lastErr error
	for _, p := range paths {
		req, err := http.NewRequest(http.MethodGet, base+p.path, nil)
		if err != nil {
			lastErr = err
			continue
		}
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, size))
		resp.Body.Close()
		d := time.Since(start)
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d (%s)", resp.StatusCode, p.path)
			continue
		}
		if err != nil && err != io.EOF {
			lastErr = err
			continue
		}
		return p.kind, n, d, resp.StatusCode, resp.Header.Get("Server"), nil
	}
	return "", 0, 0, 0, "", lastErr
}

func mbps(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) * 8 / d.Seconds() / 1e6
}

func mbPerSec(bytes int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(bytes) / d.Seconds() / (1024 * 1024)
}

// bwProbe 执行吞吐测试并返回多行文本与结构化信息。
func bwProbe(target string) (string, *bwInfo) {
	client := bwHTTPClient(bwcfg.timeout)
	base := ""
	var kind string
	var status int
	var srvHeader string
	for _, u := range bwBaseURLs(target) {
		k, _, _, st, sh, err := bwDownload(client, u, 256<<10)
		if err == nil {
			base, kind, status, srvHeader = u, k, st, sh
			break
		}
	}
	var b strings.Builder
	if base == "" {
		return fmt.Sprintf("  Bandwidth:\t%s 无法访问 HTTP 服务（请确认端口或用 -bw-server 自建端点）", target), nil
	}
	fmt.Fprintf(&b, "  Bandwidth to %s [%s]:", base, kind)
	if srvHeader != "" {
		fmt.Fprintf(&b, " HTTP %d, Server: %s", status, srvHeader)
	}

	total := bwcfg.bytes
	if total <= 0 {
		total = 8 << 20
	}
	// 单流基准：先取 min(1MB, total)
	singleSize := total
	if singleSize > 1<<20 {
		singleSize = 1 << 20
	}
	_, n1, d1, _, _, err := bwDownload(client, base, singleSize)
	if err != nil {
		return b.String() + fmt.Sprintf("\n    单流测试失败: %v", err), nil
	}
	single := mbps(n1, d1)
	fmt.Fprintf(&b, "\n    单流:  %.2f Mbps (%.2f MB/s), 传输 %.2f MB / %.2fs",
		single, mbPerSec(n1, d1), float64(n1)/(1024*1024), d1.Seconds())

	// 多流并发聚合
	streams := max(1, bwcfg.streams)
	per := total / int64(streams)
	if per < 4096 {
		per = 4096
	}
	start := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var got int64
	var warns []string
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, n, _, _, _, err := bwDownload(client, base, per)
			mu.Lock()
			defer mu.Unlock()
			got += n
			if err != nil {
				warns = append(warns, err.Error())
			} else if k == "http" && n < per/2 {
				warns = append(warns, "响应体较小，多流吞吐可能被服务端内容长度限制")
			}
		}()
	}
	wg.Wait()
	d := time.Since(start)
	agg := mbps(got, d)
	fmt.Fprintf(&b, "\n    %d 流:  %.2f Mbps (%.2f MB/s), 传输 %.2f MB / %.2fs",
		streams, agg, mbPerSec(got, d), float64(got)/(1024*1024), d.Seconds())
	if single > 0 {
		fmt.Fprintf(&b, " (多流/单流 = %.2fx)", agg/single)
	}
	if len(warns) > 0 {
		fmt.Fprintf(&b, "\n    提示: %s", strings.Join(warns, "; "))
	}

	info := &bwInfo{DownMbps: agg, SingleMbps: single, Streams: streams, Bytes: got}

	// 上传测试仅在内建或 Cloudflare 端点开启，避免向无关服务写入数据
	if bwcfg.upload && (kind == "nsnali" || kind == "cloudflare") {
		upPath := "/__nsnali/up"
		if kind == "cloudflare" {
			upPath = "/__up"
		}
		payload := make([]byte, 64<<10)
		_, _ = rand.Read(payload)
		upSize := total
		if upSize > 8<<20 {
			upSize = 8 << 20
		}
		req, err := http.NewRequest(http.MethodPost, base+upPath, io.LimitReader(repeatingReader{payload}, upSize))
		if err != nil {
			fmt.Fprintf(&b, "\n    上传构造失败: %v", err)
		} else {
			req.Header.Set("Content-Type", "application/octet-stream")
			start := time.Now()
			resp, err := client.Do(req)
			if err != nil {
				fmt.Fprintf(&b, "\n    上传失败: %v", err)
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				du := time.Since(start)
				info.UpMbps = mbps(upSize, du)
				fmt.Fprintf(&b, "\n    上传:  %.2f Mbps (%.2f MB/s), %.2f MB / %.2fs [HTTP %d]",
					info.UpMbps, mbPerSec(upSize, du), float64(upSize)/(1024*1024), du.Seconds(), resp.StatusCode)
			}
		}
	}
	return b.String(), info
}

// repeatingReader 循环复用同一块缓冲区，避免上传测试占用大量内存。
type repeatingReader struct {
	buf []byte
}

func (r repeatingReader) Read(p []byte) (int, error) {
	if len(r.buf) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.buf)
	return n, nil
}
