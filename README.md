# nsnali — nslookup + nali + ping + trace + mtr + tcping + ptr + asn + whois + cert + scan

> 🚀 **v1.5 更新：第二档 + 第三档增强——`-report` 一键体检报告（Markdown/HTML）、`-batch`/`-watch` 批量与巡检告警、`-config`/`-output jsonl`、`-tlsfp` TLS 能力矩阵、`-bgp` BGP 视角、`-geocheck` 多源归属地校验、`-tui` 实时路由面板、`-netstat-html` 网段分布可视化、单元测试与 golden 测试、Docker/Homebrew/Scoop/AUR 分发。**
> 🚀 **v1.4 更新：第一档增强——`-udp` UDP 探测、`-quic` QUIC/HTTP3 探测、`-paris` 多路径路由跟踪、`-bw` TCP/HTTP 吞吐测速、`-doh`/`-dot`/`-dnssec` 加密 DNS 与 DNSSEC 验证、`-route`/`-iface` 路由查看与出口绑定、`-rdap` 注册信息查询。**
> 🚀 **v1.1.0 更新：IP 库首次运行自动下载，jsDelivr CDN 加速，支持自建镜像，无需手动准备 xdb。**

## 构建
    go mod download
    go build -o nsnali .

## IP 库（自动下载）
首次运行自动下载到缓存目录：`~/.cache/nsnali`（macOS: `~/Library/Caches/nsnali`，Windows: `%LocalAppData%\nsnali`）。

下载顺序：自建镜像 → jsDelivr（cdn / fastly / gcore / testingcf）→ GitHub raw。
jsDelivr 单文件限 20MB，v6 库约 37MB 会被拒，自动回退 GitHub。

自建镜像（如 Caddy 文件服务器）优先级：`-mirror` 参数 > `NSNALI_MIRROR` 环境变量 > 编译时注入：

    go build -ldflags "-s -w -X main.selfMirror=https://files.example.com/nsnali/" -o nsnali .

也可把 xdb 放在可执行文件同目录或当前目录，优先使用。

## 用法
    ./nsnali www.baidu.com                  # A + AAAA，带归属地
    ./nsnali -s 8.8.8.8 -t A,MX,TXT qq.com  # 指定服务器和记录类型
    ./nsnali 8.8.8.8                        # 直接查 IP
    dig qq.com | ./nsnali                   # nali 模式
    ./nsnali -update                        # 重新下载 IP 库
    ./nsnali -no-v6 qq.com                  # 只用 IPv4 库，免下 37MB
    ./nsnali -ping www.baidu.com            # 解析后 ping 每个 IP，显示延迟/丢包
    ./nsnali -ping -t A -ping-count 5 qq.com # 只 ping A 记录，发 5 个包
    ./nsnali -trace www.baidu.com           # 路由跟踪，每跳带归属地（需 root）
    sudo ./nsnali -trace -trace-hop 15 8.8.8.8  # 指定最大跳数
    sudo ./nsnali -mtr 8.8.8.8              # 持续路由探测，Ctrl+C 停止
    sudo ./nsnali -mtr -mtr-rounds 5 -mtr-count 3 223.5.5.5  # 只跑 5 轮
    ./nsnali -tcping -tcping-port 443 www.baidu.com  # TCP 443 测延迟丢包（无需 root）
    ./nsnali -ptr 8.8.8.8                   # 反查域名 → dns.google
    ./nsnali -asn 8.8.8.8                   # ASN 运营商 → AS15169 GOOGLE
    ./nsnali -whois github.com              # 注册商/创建/到期时间
    ./nsnali -whois -whois-full 8.8.8.8     # WHOIS 原始全文
    ./nsnali -cert www.baidu.com            # HTTPS 证书/有效期/TLS 版本
    ./nsnali -cert -cert-insecure 1.1.1.1   # 自签证书场景跳过校验
    ./nsnali -http www.baidu.com             # HTTP/HTTPS 探测（状态码/耗时/TLS 握手）
    ./nsnali -san -san-resolve www.baidu.com # 证书 SAN 反查关联域名
    ./nsnali -dns-compare www.baidu.com      # 多 DNS 服务器对比
    ./nsnali -asnpath 8.8.8.8                # ASN 路径分析（跨境/跨运营商）
    ./nsnali -netstat 114.114.114.0/24      # IP 段归属地分布统计
    ./nsnali -fingerprint -fingerprint-ports 22,80,443 1.1.1.1  # 服务指纹识别
    ./nsnali -mtu 223.5.5.5                 # 路径 MTU 探测
    ./nsnali -trace6 www.baidu.com          # IPv6 路由跟踪
    ./nsnali -udp -udp-port 53 223.5.5.5    # UDP 往返探测（DNS/NTP/SNMP/自定义载荷）
    ./nsnali -quic 1.1.1.1                  # QUIC/HTTP3（UDP/443）探测
    ./nsnali -paris 8.8.8.8                 # 多路径路由跟踪（ECMP，需 root）
    ./nsnali -bw www.baidu.com              # TCP/HTTP 吞吐测速（单流+多流）
    ./nsnali -bw-server -bw-listen 0.0.0.0:8080  # 启动内置测速服务端
    ./nsnali -doh -dot -dnssec github.com   # 加密 DNS 与 DNSSEC 验证
    ./nsnali -route 223.5.5.5               # 本机路由表/出口网卡/源 IP
    ./nsnali -iface eth0 -ping 223.5.5.5    # 绑定出口网卡探测
    ./nsnali -rdap github.com               # RDAP 注册信息（WHOIS 替代）
    ./nsnali -report www.baidu.com          # 一键体检报告（Markdown）
    ./nsnali -report -report-html -report-out report.html www.baidu.com
    ./nsnali -batch targets.txt             # 批量并发探测
    ./nsnali -watch -watch-interval 30s -batch targets.txt  # 定时巡检 + 阈值告警
    ./nsnali -config config.json -report www.baidu.com      # 从 JSON 配置读参数
    ./nsnali -tlsfp www.baidu.com           # TLS 版本/套件/ALPN 能力矩阵
    ./nsnali -bgp 8.8.8.8                   # BGP 宣告/起源/可见性
    ./nsnali -bgp-routes -bgp AS15169       # AS 概览 + 宣告前缀（或加 bgp-state 路由）
    ./nsnali -geocheck 8.8.8.8              # 多源归属地交叉校验
    ./nsnali -tui 8.8.8.8                   # 实时路由面板
    ./nsnali -netstat-html net.html 114.114.114.0/24  # 网段分布 HTML 可视化
    ./nsnali -t A -output json www.baidu.com  # 结构化输出（json/csv/jsonl）
    ./nsnali -scan -scan-ports 22,80,443 1.1.1.1       # 单 IP 端口扫描
    ./nsnali -scan -scan-ports 80,443 192.168.1.0/24   # CIDR 段扫描
    ./nsnali -scan -scan-ports 80,443 192.168.1.1-100  # IP 范围扫描
    ./nsnali -scan -scan-ports 80,443 -scan-max-hosts 8 AS15169  # ASN 扫描

## Ping 功能实现

代码在 `ping.go`，`main.go` 只新增 3 个参数：`-ping`、`-ping-count`（默认 3）、`-ping-timeout`（默认 3s）。

双引擎设计：

1. **优先纯 Go ICMP**：用 `github.com/go-ping/ping`，`SetPrivileged(false)` 在 Linux 上走内核非特权 ping socket，无需 root，拿到精确的 min/avg/max 与丢包率。
2. **自动降级到系统 `ping`**：当内核禁用 ping socket（例如 `/proc/sys/net/ipv4/ping_group_range` 为 `1 0`）时，改用 `os/exec` 调用系统 ping，并用正则解析 Linux/macOS/Windows 的统计输出。

输出示例：

    Name:	www.baidu.com
    CNAME:	www.a.shifen.com
    Address: 180.101.49.44	[中国 江苏省 南京市 电信 CN]
      Ping:	延迟 min/avg/max = 7.3/7.4/7.5 ms, 丢包 0% [cmd]

`[cmd]` 表示走了降级引擎，`[icmp]` 表示纯 Go 引擎。

## Trace 功能实现

代码在 `trace.go`。用 `x/net/icmp` 的 raw socket 逐跳发送 TTL 递增的 ICMP Echo（TTL=1,2,3...），接收中间路由器返回的 **ICMP Time Exceeded**（type 11）来定位每一跳，收到 **Echo Reply** 说明到达目标即停止。关键处理：

- **包匹配**：从 Time Exceeded 携带的原始 IP 报文里解析出 Echo 的 ID/Seq，只认自己发的包，避免串包。
- **归属地**：每一跳的 IP 都调用项目已有的 `region()`，这是系统 `traceroute` 做不到的。
- **权限**：raw socket 需要 root 或 `CAP_NET_RAW`。普通用户授权一次即可免 sudo：

      sudo setcap cap_net_raw+ep ./nsnali

- **参数**：`-trace-hop`（默认 20 跳）、`-trace-timeout`（每跳默认 1s）。

> 部分网络环境中间节点可能会丢弃 TTL 过期包或不回 Time Exceeded，对应跳会显示 `*ms`，属正常现象。

输出示例：

      Trace to 223.5.5.5:
         1  169.254.68.5    [...]  0.4ms  0.3ms
         5  11.29.248.196   [United States ... US]  3.8ms  *ms

## MTR 功能实现

代码在 `mtr.go`，是 ping + trace 的融合版：持续对每一跳发包，累积统计丢包率和延迟（含 min/avg/max/StDev），Ctrl+C 停止时输出最终统计。复用了 `trace.go` 的 ICMP 探测与 ID/Seq 匹配、以及 `region()` 归属地查询。

- **参数**：`-mtr-hop`（最大跳数，默认 20）、`-mtr-count`（每跳每轮包数，默认 3）、`-mtr-rounds`（轮数，0 = 持续）、`-mtr-timeout`（每跳超时，默认 1s）。
- **权限**：同 trace，需 root 或 `CAP_NET_RAW`。
- 多轮累积统计让偶发丢包和抖动可见，比单次 trace 更适合排查网络质量问题。

## TCPing 功能实现

代码在 `tcping.go`，用 `net.DialTimeout` 建立 TCP 连接来测延迟和丢包，基于标准库、无需 root。当 ICMP 被防火墙禁止时（很多服务器的常见配置），ping 会误报不通，而 tcping 依然能测。

- **参数**：`-tcping-port`（默认 80）、`-tcping-count`（默认 4）、`-tcping-timeout`（默认 2s）。
- 可与其他探测组合：`-ping -tcping -tcping-port 443` 同时测 ICMP 和 TCP。
- 目标是域名时，内部用 `resolveA()` 解析 A 记录后逐个测。

## PTR 反向解析实现

代码在 `dns_ptr.go`，把 IP 转成反向域名（`in-addr.arpa` / `ip6.arpa`）后查 PTR 记录，复用已有 DNS 客户端。

- **参数**：`-ptr`。对直接输入的 IP 和解析出的 A/AAAA 记录都会反查，查不到显示 `PTR: -`。
- 实测：`8.8.8.8` → `dns.google`。

## ASN 查询实现

代码在 `asn.go`，通过 **Team Cymru 的 DNS 接口**查 IP 所属自治系统，复用已有 DNS 客户端，零新依赖、无需 API Key。

- 查询 `<反转IP>.origin.asn.cymru.com` 的 TXT，多条前缀时取最精确的一条；再查 `AS<号>.asn.cymru.com` 得到组织名。
- **参数**：`-asn`。对直接 IP 和解析出的 A/AAAA 都会查。
- 实测：`8.8.8.8` → `AS15169 GOOGLE - Google LLC, US [8.8.8.0/24 US arin]`；`1.1.1.1` → `AS13335 CLOUDFLARENET`。

## WHOIS 实现

代码在 `whois.go`，纯 Go 实现 RFC 3912 的 43 端口协议，不依赖系统 `whois` 命令。

- 先问 `whois.iana.org`，根据 `refer:` 递归跟进到权威服务器（最多 5 跳），再提取注册商、创建/更新时间、到期时间、状态、DNS 等关键字段。
- **参数**：`-whois`；`-whois-full` 显示原始全文。
- 实测：`github.com` → 注册商 Markmonitor Inc.，创建 2007-10-09，到期 2028-10-09。

## HTTPS 证书检查实现

代码在 `cert.go`，用标准库 `crypto/tls` 完成握手并读取证书链，零依赖。

- 显示颁发者、主题、有效期、剩余天数（含"即将过期/已过期"提示）、TLS 版本、SAN、证书链级数。
- **参数**：`-cert`、`-cert-port`（默认 443）、`-cert-timeout`（默认 3s）、`-cert-insecure`（跳过校验，用于自签证书）。
- 实测：`www.baidu.com` → TLS 1.2，GlobalSign 颁发，剩余 59 天，3 级证书链。

## 端口扫描实现

代码在 `scan.go`，并发 TCP connect 扫描（worker pool 控制并发），支持四种目标写法：

| 目标 | 示例 | 说明 |
|---|---|---|
| 单 IP | `1.1.1.1` | 直接扫描 |
| CIDR | `192.168.1.0/24` | 展开网段内主机（去掉网络/广播地址） |
| IP 范围 | `192.168.1.1-100` 或 `192.168.1.1-192.168.1.100` | 展开区间主机 |
| ASN | `AS15169` 或 `15169` | 通过 RIPEstat 查宣告网段，每个网段取代表主机 |

- **端口规格**：`-scan-ports` 支持逗号和范围，如 `22,80,443,8000-8080`；默认是常见端口列表。
- **参数**：`-scan-concurrency`（并发数，默认 100）、`-scan-timeout`（单连接超时，默认 800ms）、`-scan-max-hosts`（CIDR/ASN 最多展开主机数，默认 256，防止 ASN 主机爆炸）。
- **输出**：按主机聚合开放端口，并调用 `region()` 标注归属地。
- **ASN 数据源**：`https://stat.ripe.net/data/announced-prefixes/data.json`（免费无需 Key）。ASN 扫描只取每个网段的代表地址（网络地址+1），避免扫描整个 AS 的海量主机。

实测：`AS13335`（Cloudflare）展开网段→代表主机，逐个扫 443 并标注归属地正常。

## 第一档增强功能

### HTTP/HTTPS 探测（`-http`）

补齐 L7 视角：能解析、能 ping 通，但页面打不开或返回 403 时，用它定位卡在哪一步。

```bash
./nsnali -http www.baidu.com        # 自动补全为 https://
./nsnali -http http://example.com:8080/path
```

输出状态码、总耗时、TTFB、TLS 握手耗时、DNS 解析耗时、建连耗时、响应大小、Server 头，以及 CSP / HSTS / X-Frame-Options 等安全响应头和重定向链。

参数：`-http-method`（默认 GET）、`-http-timeout`（默认 10s）、`-http-insecure`（跳过 TLS 校验）。

### 证书 SAN 反查（`-san`）

从目标站证书的 Subject Alternative Name 提取所有关联域名——一次输入挖出一批同证书覆盖的域名，是资产测绘的经典入口。

```bash
./nsnali -san www.baidu.com                 # 列出关联域名
./nsnali -san -san-resolve www.baidu.com    # 并反查每个域名的解析结果
```

具体域名优先展示，通配符（`*.xxx.com`）标注其覆盖根域。参数：`-san-port`（默认 443）、`-san-limit`（默认 30）、`-san-resolve`。

### 多 DNS 对比（`-dns-compare`）

并发查询多个 DNS 服务器，对比返回结果的一致性与延迟，可用于排查 DNS 污染/劫持。

```bash
./nsnali -dns-compare www.baidu.com
./nsnali -dns-compare -dns-compare-servers "223.5.5.5,8.8.8.8" www.baidu.com
```

输出每个服务器的延迟与解析结果、共识 IP、分歧 IP（括号内为返回该 IP 的服务器数）、最快服务器；无共识 IP 时给出投毒警告。

### ASN 路径分析（`-asnpath`）

把路由跟踪的每一跳关联到所属自治系统，统计运营商切换与国家切换次数，判断路径是否绕路或出境。

```bash
./nsnali -asnpath 8.8.8.8                    # 需 root/CAP_NET_RAW
./nsnali -asnpath -asnpath-hop 30 8.8.8.8
```

输出逐跳的 AS 号与组织名，跨运营商的跳标记 `*`，并汇总途经地区、末端 AS。这是纯归属地做不到的——归属地说明"在哪"，ASN 路径说明"怎么过去的"。参数：`-asnpath-hop`（默认 20）。

## 第二档增强功能

### IP 段归属地分布统计（`-netstat`）

对一个网段做"地理画像"——单看一个 IP 只知道在哪，看一个 /16 的分布就能知道这个网段是集中在某地还是全球分散（CDN 特征）。

```bash
./nsnali -netstat 114.114.114.0/24          # 统计网段分布
./nsnali -netstat -netstat-max 1024 AS13335 # 也支持 ASN
```

输出国家、省市、运营商三级分布（数量 + 占比），并自动判断特征（跨 N 国 = CDN/Anycast，跨 N 运营商 = ISP 骨干网段）。参数：`-netstat-max`（默认 4096）、`-netstat-top`（默认 10）。

### 服务指纹识别（`-fingerprint`）

连上开放端口后抓 banner，识别具体服务与版本——端口扫描告诉你"80 开着"，指纹识别告诉你"这是 nginx/1.24.0"。

```bash
./nsnali -fingerprint -fingerprint-ports 22,80,443 1.1.1.1
```

内置 SSH / FTP / SMTP / POP3 / IMAP / MySQL / Redis / PostgreSQL / MongoDB / Memcached / HTTP / Elasticsearch 等指纹规则。参数：`-fingerprint-ports`、`-fingerprint-timeout`（默认 3s）。

### 路径 MTU 探测（`-mtu`）

发送带 DF 标志的大包，二分查找路径上不会触发分片的最大报文大小。用于排查 VPN/隧道环境下大包被丢、PMTU 黑洞导致的传输卡顿。

```bash
./nsnali -mtu 223.5.5.5
```

实现上调用系统 ping 的 DF 模式（Linux `-M do` / BSD 系 `-D`），并解析 `message too long, mtu=N` 提示加速收敛。参数：`-mtu-min`（默认 576）、`-mtu-max`（默认 1472）、`-mtu-timeout`。

### IPv6 路由跟踪（`-trace6`）

用 ICMPv6 的 Hop Limit 机制做 IPv6 路由跟踪，与 IPv4 版对称。

```bash
./nsnali -trace6 www.baidu.com
```

### 结构化输出（`-output json|csv`）

把解析与探测结果以机器可读格式输出，便于接入其它系统做批量分析与长期监控。

```bash
./nsnali -t A -ping -ptr -asn -output json 8.8.8.8
./nsnali -t A,CNAME -output csv www.baidu.com > result.csv
```

JSON 为数组（每条记录一个对象），字段包含 domain / type / value / region / asn / ptr / ping / tcping / services / http / mtu 等；CSV 带固定表头，可直接导入 Excel 或数据库。

## v1.4 增强：协议盲区与出口控制

### UDP 探测（`-udp`）

ICMP 和 TCP 都覆盖不了 UDP；DNS、NTP、SNMP、QUIC、游戏服丢包时只能靠它。按端口自动构造协议请求并校验响应：

- **53**：发 DNS 查询，解析 Rcode 与答案数
- **123**：发 NTPv4 客户端请求，解析 mode / stratum 并估算本机时钟偏移
- **161**：发 SNMPv2c get-request（sysDescr.0）
- **其他端口**：默认发送探测串，或用 `-udp-payload` 指定十六进制载荷

```bash
./nsnali -udp -udp-port 53 -udp-count 3 223.5.5.5
./nsnali -udp -udp-port 123 ntp.aliyun.com
```

对 connected UDP socket，收到 ICMP Port Unreachable 时会明确输出"端口关闭"；超时则标注"无响应"——UDP 无连接，无响应可能是丢包或防火墙静默丢弃，不等于端口关闭。参数：`-udp-port`、`-udp-count`、`-udp-timeout`、`-udp-payload`。

### QUIC/HTTP3 探测（`-quic`）

纯标准库按 RFC 9000/9001 构造真实的 QUIC v1 Initial 包：HKDF 从 DCID 派生 client initial secret / key / iv / hp，手写 TLS 1.3 ClientHello（含 X25519 key_share、SNI、ALPN `h3`），AES-128-GCM 加密并用 AES-ECB 做首部保护，填充到 1200 字节后发往 UDP/443，按响应类型判定：

- `Retry`：服务端确认支持 QUIC 并要求重试
- `Initial` / `Handshake`：服务端已接受并回应
- `Version Negotiation`：服务端不支持 v1，但 QUIC 栈存在
- 无响应：UDP/443 被丢弃或不支持 QUIC

密钥派生用 RFC 9001 Appendix A.1 官方向量做了单元测试校验。参数：`-quic-port`（默认 443）、`-quic-timeout`（默认 3s）。

### 多路径路由跟踪（`-paris`）

传统 traceroute 固定 ICMP ID/Seq，在 ECMP 负载分担网络里只能看到一条路径。Paris Traceroute 固定 TTL、变化 ICMP ID（即变化五元组哈希输入），每跳发多条流，收集所有不同的应答节点：

```bash
sudo ./nsnali -paris -paris-flows 4 -paris-hop 20 8.8.8.8
```

输出每跳的多个节点（带归属地与各自 RTT），并汇总"不同应答节点数"和"存在多路径/负载分担的跳数"。参数：`-paris-flows`、`-paris-hop`、`-paris-timeout`，需 root 或 CAP_NET_RAW。

### 吞吐测速（`-bw` / `-bw-server`）

定位"延迟低但传输慢"的单流限速与带宽瓶颈。先测单流，再做多流并发聚合，给出 Mbps / MB/s 与聚合倍率。兼容三种服务端：

1. **nsnali 内置端点**：`nsnali -bw-server` 启动，提供 `/__nsnali/down?bytes=N` 与 `/__nsnali/up`
2. **Cloudflare 公共端点**：自动尝试 `/__down?bytes=N` 与 `/__up`
3. **任意普通 HTTP/HTTPS 服务**：读取响应体前 N 字节，响应体过小时给出提示

```bash
./nsnali -bw www.baidu.com
./nsnali -bw -bw-bytes 16777216 -bw-streams 4 -bw-upload 127.0.0.1:8080
./nsnali -bw-server -bw-listen 0.0.0.0:8080   # 在内网机器上启动服务端
```

参数：`-bw-bytes`（默认 8MB）、`-bw-streams`（默认 4）、`-bw-timeout`、`-bw-port`、`-bw-upload`（仅对内置/Cloudflare 端点生效，避免向无关服务写入数据）、`-bw-server`、`-bw-listen`。

### 加密 DNS 与 DNSSEC（`-doh` / `-dot` / `-dnssec`）

与 `-dns-compare` 互补，用于区分 CDN 轮询与 DNS 污染/劫持：

```bash
./nsnali -doh -dot -dnssec github.com
./nsnali -doh -doh-url https://dns.google/dns-query github.com
```

- `-doh`：RFC 8484（`application/dns-message` POST），默认 `https://dns.alidns.com/dns-query`
- `-dot`：RFC 7858 TCP-TLS，默认 `dns.alidns.com:853`
- `-dnssec`：带 DO 位查询，检查 AD 标志与 RRSIG 签名算法/签名者/到期时间，给出"已通过 DNSSEC 验证 / 收到签名但未验证 / 未签名"结论

参数：`-doh-url`、`-dot-server`、`-secure-dns-timeout`（默认 3s）。

### 本机路由与出口绑定（`-route` / `-iface`）

```bash
./nsnali -route 223.5.5.5            # 出口网卡、MAC、源 IP、匹配路由、下一跳归属地
./nsnali -iface eth0 -ping 223.5.5.5 # 强制从 eth0 探测
./nsnali -iface 10.0.0.5 -trace 8.8.8.8
```

- `-route`：Linux 直接解析 `/proc/net/route` 做最长前缀匹配，并读取 `/sys/class/net/<iface>/address` 获取 MAC；其他系统回退到 `netstat -rn` / `route print` / `ip route get`。同时通过 UDP connect 获取内核选定的源 IP 并标注归属地。
- `-iface`：接受网卡名或 IPv4 地址，统一作用于 DNS 查询、tcping、HTTP、证书、WHOIS、扫描、指纹、UDP/QUIC、吞吐测速、DoH/DoT、RDAP 以及 raw ICMP 的 trace/mtr/paris。多线 BGP 主机上可分别测试各线路质量。

### RDAP 注册信息（`-rdap`）

RDAP 是 WHOIS 的现代 JSON 替代（RFC 7483/7484），部分新 gTLD 已不再提供 WHOIS：

```bash
./nsnali -rdap github.com
./nsnali -rdap 8.8.8.8
```

先查 IANA 引导文件（`dns.json` / `ipv4.json` / `ipv6.json`，缓存于 `~/.cache/nsnali`，7 天有效）定位权威服务器，再查询注册商、注册/到期/更新时间、域名状态、名称服务器；IP 查询返回网段、国家、Handle 与事件。参数：`-rdap-server`（跳过引导）、`-rdap-timeout`（默认 5s）。

## v1.5 增强：工具链与差异化能力

### 一键体检报告（`-report`）

把 DNS、归属地、ASN、PTR、ping、tcping/443、HTTP/HTTPS、证书、路由、DNSSEC、MTU 串成一份报告，自动生成结论，适合直接贴工单或存档。

```bash
./nsnali -report www.baidu.com                          # Markdown 输出到终端
./nsnali -report -report-html -report-out report.html www.baidu.com
./nsnali -report -report-dnssec -report-mtu www.baidu.com
./nsnali -report -output json www.baidu.com             # 结构化 JSON
```

- 结论规则：无解析记录、证书已过期/30 天内到期、HTTP ≥400、ICMP 丢包、TCP/443 不可达（IPv6 不可达会提示可能无 IPv6 出口）。
- 参数：`-report-html`、`-report-out`（默认 stdout）、`-report-ping`（默认开）、`-report-http`（默认开）、`-report-cert`（默认开）、`-report-route`（默认开）、`-report-dnssec`、`-report-mtu`。

### 批量探测（`-batch`）与定时巡检（`-watch`）

```bash
# targets.txt 每行一个域名/IP，# 开头为注释
./nsnali -batch targets.txt                             # 文本汇总表
./nsnali -batch targets.txt -batch-ping -batch-http -output json
./nsnali -watch -watch-interval 30s -batch targets.txt  # 持续巡检，Ctrl+C 退出
./nsnali -watch -watch-count 3 -watch-loss 20 -watch-latency 200 -watch-cert-days 14 223.5.5.5
```

- 批量探测默认做 DNS + TCP(`-tcping-port`) + 证书(443)，`-batch-ping` / `-batch-http` 可追加；并发数 `-batch-concurrency`（默认 8）。
- 巡检强制采集延迟/丢包，按 `-watch-loss`（默认 20%）、`-watch-latency`（默认 200ms）、`-watch-cert-days`（默认 14 天）告警，输出 `[ALERT]` 行；`-output jsonl` 时每轮输出 JSON 行，便于接入日志/监控。
- 状态分级：`OK` / `WARN`（丢包、HTTP≥400、证书<30 天、TCP 不通）/ `FAIL`（解析失败、全丢包、不可达、证书过期）。

### 配置文件（`-config`）与流式输出（`-output jsonl`）

```json
{
  "server": "223.5.5.5",
  "t": "A,MX",
  "ping": true,
  "ping-count": 5,
  "report": true,
  "report-html": true
}
```

```bash
./nsnali -config config.json -report www.baidu.com   # 命令行参数仍优先于配置文件
./nsnali -t A -output jsonl 223.5.5.5 8.8.8.8 2>/dev/null  # 每处理一条立即输出一行 JSON
```

- 配置键名与 flag 名完全一致，支持字符串、数字、布尔、字符串数组；未知键会告警并忽略。
- `jsonl` 模式下人类可读文本自动改道 stderr，stdout 只保留 JSON 行，可直接 `| jq`。

### TLS 能力矩阵（`-tlsfp`）

类似 `sslyze` / `nmap ssl-enum-ciphers` 的核心能力，全部用标准库实现：

```bash
./nsnali -tlsfp www.baidu.com
```

输出 TLS 1.0~1.3 支持情况、ALPN 协商结果（h2 / http/1.1）、证书 SHA-256 指纹、公钥与签名算法、证书链级数、OCSP 装订状态，以及 TLS 1.2 常见密码套件逐个支持结果与 TLS 1.3 实际协商套件。参数：`-tlsfp-port`（默认 443）、`-tlsfp-timeout`（默认 3s）。

### BGP 视角（`-bgp`）

基于 RIPEstat 公共 API，展示"路由表怎么宣告"，与 `-asnpath`（"数据包怎么走"）互补：

```bash
./nsnali -bgp 8.8.8.8              # 前缀、宣告状态、相关 AS、起源 AS、IPv4/IPv6 可见性、更粗/更细前缀
./nsnali -bgp AS15169              # AS 持有者、分配区间、宣告前缀列表（默认显示前 8 个）
./nsnali -bgp-routes -bgp 8.8.8.8  # 追加 bgp-state 路由条数与 AS_PATH 样例
```

注意 Go flag 解析规则：`-bgp-routes` 需写在位置参数之前（如 `-bgp-routes -bgp AS15169`）。

### 多源归属地交叉校验（`-geocheck`）

把本地 ip2region 与 `ip-api.com`、`ipinfo.io` 对比，发现本地库过期或 Anycast 节点定位差异：

```bash
./nsnali -geocheck 8.8.8.8
```

输出三方结果（国家/省/市/运营商），以国家代码为基准给出一致性结论；在线源不可用时自动降级为仅本地结果。参数：`-geocheck-timeout`（默认 5s）。

### 实时路由面板（`-tui`）

纯标准库 ANSI 全屏刷新（不引入 TUI 框架，保证 18 平台可编译），复用 mtr 的探测与统计，按丢包率着色（绿 <10%，黄 ≥10%，红 ≥50%）：

```bash
sudo ./nsnali -tui -tui-interval 1s 8.8.8.8
sudo ./nsnali -tui -tui-count 3 -mtr-hop 10 223.5.5.5
```

### 网段分布可视化（`-netstat-html`）

```bash
./nsnali -netstat-html net.html 114.114.114.0/24   # 生成单文件 HTML（内联 CSS 条形图）
./nsnali -netstat-html - 114.114.114.0/24          # 输出到 stdout
```

页面含采样卡片（IP 数、未识别、省市/运营商/国家数）、国家/省市/运营商三段条形图与特征提示，无外部依赖。

### 测试与分发

- 单元测试：`go test ./...`（`diagnostics_test.go` 含 RFC 9001 密钥派生向量、QUIC Initial 包结构、路由最长前缀匹配、vCard 解析、echo ID/Seq 解析；`golden_test.go` 对报告/批量表格/网段统计/HTML 做 golden 对比，`UPDATE_GOLDEN=1 go test` 可更新）。
- 分发文件：`Dockerfile`（多阶段静态构建）、`Formula/nsnali.rb`（Homebrew）、`packaging/scoop/nsnali.json`（Scoop）、`packaging/aur/PKGBUILD`（Arch AUR）。
- 发版后执行 `./scripts/update-packaging.sh 1.4.0 dist/SHA256SUMS` 自动回填版本号与各平台 SHA256。

## 安装

```bash
# 1. 预编译二进制：从 Releases 下载对应平台文件，chmod +x 即可
# 2. 源码构建
go build -trimpath -ldflags "-s -w" -o nsnali .

# 3. Docker（需要 raw socket 时加 --cap-add=NET_RAW）
docker build -t nsnali .
docker run --rm --cap-add=NET_RAW nsnali -report example.com

# 4. Homebrew（本地 formula）
brew install --formula ./Formula/nsnali.rb

# 5. Scoop（Windows）
scoop install ./packaging/scoop/nsnali.json

# 6. Arch Linux（AUR 模板）
cd packaging/aur && makepkg -si
```

Linux 下普通用户使用 trace/mtr/paris/tui 需授权 raw socket：`sudo setcap cap_net_raw+ep ./nsnali`。

## 发布
**打 tag 即自动发布**：推送 `v*` 版本的 tag 会自动触发 Release，编译并发布到同名 Release，说明自动取上一个 tag 以来的提交。

    git tag v1.2 && git push origin v1.2

Release 名称、产物版本号均取自 tag 名（如 `v1.2`），无需手动填版本号。

构建目标共 18 个（`.github/workflows/release.yml`）：

| 系统 | 架构 |
|---|---|
| Linux | amd64, arm64, **loong64（龙芯）**, **riscv64（RISC-V）** |
| Windows | amd64, arm64 |
| macOS | amd64, arm64 |
| FreeBSD / OpenBSD / NetBSD | amd64, arm64 |
| DragonFly BSD | amd64 |
| Solaris / illumos | amd64 |
| AIX | ppc64 |

均为 `CGO_ENABLED=0` 纯静态编译，已本地交叉编译验证全部通过。

Release 通过 GITHUB_TOKEN 调用 API 创建，无需额外配置。如需用 SSH deploy key 推送代码，已生成一对 ed25519 密钥：

- 公钥：`/workspace/nsnali_deploy_key.pub` —— 添加到仓库 Settings → Deploy keys（需要写权限时勾选 Allow write access）
- 私钥：`/workspace/nsnali_deploy_key` —— 妥善保管，不要提交到仓库

可在仓库 Settings → Variables 设 `NSNALI_MIRROR`，编译时注入自建 IP 库镜像。

## 更新日志
- v1.5.0：第二档 + 第三档增强——`-report` 一键体检（Markdown/HTML/JSON）、`-batch`/`-watch` 批量与巡检告警、`-config` 配置与 `-output jsonl`、`-tlsfp` TLS 能力矩阵、`-bgp` BGP 视角、`-geocheck` 多源归属地校验、`-tui` 实时路由面板、`-netstat-html` 网段可视化；golden 测试、Dockerfile/Homebrew/Scoop/AUR 分发与 `scripts/update-packaging.sh`
- v1.4.0：第一档增强——`-udp` UDP 探测、`-quic` QUIC/HTTP3 探测、`-paris` 多路径路由跟踪、`-bw`/`-bw-server` 吞吐测速、`-doh`/`-dot`/`-dnssec` 加密 DNS 与 DNSSEC 验证、`-route`/`-iface` 路由查看与出口绑定、`-rdap` 注册信息查询；新增单元测试（含 RFC 9001 密钥派生向量）
- v1.3.0：第二档增强（`-netstat` 网段分布、`-fingerprint` 服务指纹、`-mtu` 路径 MTU、`-trace6` IPv6 跟踪、`-output json/csv`）与第一档增强（`-http`、`-san`、`-dns-compare`、`-asnpath`）
- v1.2.0：完整网络工具集（`-ping`/`-trace`/`-mtr`/`-tcping`/`-ptr`/`-asn`/`-whois`/`-cert`/`-scan`）、18 平台 Release 构建矩阵、推送 tag 自动发布
- v1.1.0：IP 库自动下载（jsDelivr CDN 加速 + GitHub 回退）、自建镜像（-mirror / NSNALI_MIRROR / ldflags）、-update、-no-v6
- v1.0.0：nslookup + nali，支持 A/AAAA/CNAME/MX/NS/TXT、截断转 TCP、nali 管道模式
