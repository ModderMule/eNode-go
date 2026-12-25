# eNode-go

原始 `eNode` eD2K/eMule 服务端项目的 Go 版本实现。

[English README](README.md)

## 包含内容

- 核心 eD2K 协议模块（`ed2k/*`）
- 运行入口（`cmd/enode/main.go`）
- YAML 配置加载器（`config/*`）
- 存储引擎：
  - `memory`
  - `mysql`（基于 `database/sql` + `go-sql-driver/mysql`）
  - `mongodb`（官方 MongoDB Go 驱动）
- 核心模块单元测试
- 面向真实 MySQL/Mongo 的 Dockertest 集成测试

## 特性

- TCP/UDP 操作码支持
- TCP/UDP 协议混淆
- 混淆低 ID（LowID）检测
- Lugdunum/eMule 扩展协议
- gzip 压缩
- LowID 回调（IPv4；当请求方仅能通过 IPv6 到达时，使用 `OP_CALLBACKREQUESTED_IPV6`）
- NAT 穿透服务端（`OP_VC_NAT_HEADER`、`OP_NAT_REGISTER`、`OP_NAT_SYNC2`）：双栈 UDP 打洞，支持 LowID↔LowID 与被防火墙隔离的 IPv6↔IPv6 对端（每个客户端保存一个 v4 和一个 v6 候选端点，优先 v6）；由 `natTraversal.ipv6` 控制（默认开启，需 `ipv6.enabled`）。仅为登录到本服务器的客户端配对，并通过 TCP 标志 `SRV_TCPFLG_NAT_RENDEZVOUS (0x40000)` 及 `OP_SERVERIDENT` 中的 NAT 端口标签对外通告。跨服务器的 LowID 回连使用外部回连（`natTraversal.foreignCallback`，默认开启，UDP 标志 `0x100000`；每个源地址突发 10 次、之后每分钟 60 次，由 `natTraversal.foreignBurst`/`foreignPerMinute` 配置；每个源地址 10 分钟内最多 60 个不同目标；每个目标每分钟最多唤醒 6 次；3 秒内未收到 `0x9F` 时以目标最近已知的 UDP 端口回复 `0xA7`；服务器公布自身 IPv6 时也支持经 IPv6 的外部回连，见 [`docs/lowid-hole-punch.md`](docs/lowid-hole-punch.md)）。详见 [`docs/ipv6-client-implementation-spec.md`](docs/ipv6-client-implementation-spec.md) §9。
- IPv6 双栈：接受 IPv6 登录、记录并校验各客户端的 IPv6、发布 IPv6 源，并在 `OP_SERVERLIST` 中通告 IPv6 对端服务器（兼容 eMuleAI/eMuleQt 的 `CT_MOD_*`）。详见 [`docs/ipv6-client-implementation-spec.md`](docs/ipv6-client-implementation-spec.md)。设置 `ipv6.enabled: false` 可恢复纯 IPv4 行为。
- 与 ed2k-server 相同的 LowID↔LowID 打洞（`natTraversal.holePunch`，默认开启，TCP 标志 `0x20000`，TCP `0x60`/`0x61`/`0x62`），eMuleQt 与 aMule 均支持：服务器通过 TCP 把双方的 UDP 端点告知对方，由双方自行打洞。启用 Lugdunum 回调时还支持其扩展（TCP 标志 `0x100000`，先唤醒目标）；服务器通告自身 IPv6 时也交换 IPv6 端点。详见 [`docs/lowid-hole-punch.md`](docs/lowid-hole-punch.md)。
- 支持大于 4 GiB 的文件
- 管理面板：仅用 Go 标准库（零第三方依赖）通过 HTTP 提供的自包含分页（标签页）HTML。状态页展示实时的客户端 / 文件 / LowID / 对等服务器数量、监听端口、已启用特性、版本与运行时长；其余标签页列出客户端、文件、对等服务器、过滤器、封禁、自动化查询者、拒绝统计、健康状况、运行时、账户以及生效配置（隐藏密钥）。默认开启且仅绑定 `127.0.0.1`；状态页之外的内容需要回环访问或配置 `admin.username` / `admin.password`。详见 [`docs/admin-status-dashboard.md`](docs/admin-status-dashboard.md)。公开的 `GET /healthz` 与 `GET /status` 由 Meta API 的 HTTP 监听端口提供，详见 [`docs/meta-api.md`](docs/meta-api.md#health-and-status)。
- 内存引擎快照：可将内存中的索引按周期及关闭时持久化为 gob 文件，并在启动时重新载入，
  重启后无需再依赖客户端重新上报来重建索引。默认关闭；恢复后的状态与 mysql 引擎重启后
  完全一致。详见 [`docs/storage-snapshot.md`](docs/storage-snapshot.md)。
- 每个客户端的文件发布上限：Lugdunum 的 `softLimit` / `hardLimit`，现已可配置并真正生效。
  软上限是单个客户端同时可发布的不同文件数：超过后向客户端发送一次警告并忽略新增的文件。
  硬上限是单个数据包可声明的文件数：达到后告知原因并断开连接；标准 eMule 每个数据包最多
  只发送 200 个文件，因此不会触发。
  详见 [`docs/server-client-communication.md`](docs/server-client-communication.md#per-client-publish-limits)。
- 请求前必须登录：除 `OP_LOGINREQUEST` 与 `OP_DISCONNECT` 外的所有 TCP 操作码，在会话尚未登录时一律拒绝，
  因此任何内容都无法在缺少可记账、可清理的身份的情况下写入索引。
  详见 [`docs/server-client-communication.md`](docs/server-client-communication.md#login-precondition)。
- 文件以 `(哈希, 大小)` 共同标识，符合协议本意：三种存储引擎均以该二元组为键，
  因此当某次上报使用了已存在的哈希却给出不同大小时，它会得到属于自己的记录，
  而不会覆盖他人的记录。缺少有效大小的记录会被直接拒绝，因为它永远无法被提供下载。
  详见 [`docs/server-client-communication.md`](docs/server-client-communication.md#file-identity)。
- eD2K 搜索中的 Torrent、Usenet、Kad 与网页结果：每次 TCP 与 UDP 搜索的关键词会通过 `MetaIngest` 服务（兼容 gRPC，基于共享契约 [`enodemeta`](https://github.com/ModderMule/enodemeta)）转发给 torrent-crawler / usenet-crawler / kademlia-crawler / web-crawler 守护进程，其结果合并进同一个回复中。Torrent、Usenet 与网页条目使用伪哈希与 `FT_META_*` 标签，Kad 条目是真实的 eD2K 文件；所有条目都在文件名前加上前缀（`[torrent] ` / `[usenet] ` / `[kad] ` / `[web] `），便于普通客户端区分。每个网络、其订阅源以及结果缓存均为可选项，默认关闭。详见 [`docs/meta-search.md`](docs/meta-search.md)。
- 按文件哈希搜索与相关文件搜索，行为与 Lugdunum 一致：`ed2k::<hash>` 搜索词（eMule 粘贴 ed2k 链接时发送的内容，也是 ed2k.shortypower.org 等网页前端向各服务器查询时使用的格式）可通过 TCP 与 UDP 找到该文件；`related::<hash>`（eMule 的“搜索相关文件”）返回共享该文件的用户还共享的其他文件，前提是至少有 `tcp.relatedSearch.minClients`（默认 5）个用户共享该文件。详见 [`docs/server-client-communication.md`](docs/server-client-communication.md#hash-and-related-search)。
- 防火墙复检：已登录客户端在端口变为可达（VPN/NAT-PMP 映射较晚完成）或端口变化后发送 `OP_RECHECKFIREWALL`（0x27），服务器在同一会话中将其提升为 HighID（`tcp.firewallRecheck`，标志位 0x800000）。详见 [`docs/server-client-communication.md`](docs/server-client-communication.md#firewall-recheck)。
- ed3k 索引节点（可选，默认关闭）：服务器同时作为 ed3k（eD2K 的 QUIC 后继网络）的索引节点运行，
  不承担 Kad 路由职责。它把每个文件的来源、关键词与评论保存在所配置的存储引擎中
  （memory、MySQL、MongoDB，关键词搜索可用 Manticore），中转打洞请求，并通过 `OP_SERVERIDENT`
  （`ST_ED3K`）向 eD2K 客户端公布自己。可选的桥接功能会把同时支持 eD2K 的 ed3k 节点列为 eD2K 来源。
  详见 [`docs/ed3k-index-node.md`](docs/ed3k-index-node.md)。
- 易于扩展多种存储引擎

## NAT Traversal 传输截图

![NAT traversal 传输截图](docs/images/E35D333390376E311EA081CAD69D85D7.png)

## 配置

运行配置使用 YAML：

- `enode.config.yaml`

支持通过参数指定配置路径：

```bash
go run ./cmd/enode -config enode.config.yaml
```

完整配置说明（字段含义）：

```yaml
name: "eNode-go"             # 服务器名称，对外展示
description: "emule-qt.org"  # 服务器描述，对外展示
address: ""                  # 本地监听地址；空时默认 0.0.0.0
dynIp: "auto"                # 对外通告 IP；auto 时通过 testUrls 动态探测
testUrls:                    # dynIp=auto 时依次请求，取第一个可用 IPv4
  - "https://4.ipw.cn"
  - "https://ip.3322.net"
  - "https://api.ipify.org"
  - "https://checkip.amazonaws.com"

messageLowID: "You have LowID."   # LowID 登录提示
messageLogin: |-                  # 普通登录提示；可多行
  Welcome to eNode-go!
  An experimental ed2k server written in Go.
  Get eMule-Qt, the modern open-source ed2k client: https://emule-qt.org/

servers: []                  # OP_SERVERLIST 中通告的其他服务器（不含本机）；默认为空
  # - ip: "192.0.2.10"        # ip 可为 IPv4 或公网 IPv6（IPv6 放在尾部 v6 区块中通告）
  #   port: 4661
  # - ip: "2001:db8::10"
  #   port: 4661

noAssert: false              # 兼容历史行为的断言开关（默认关闭）
logLevel: "debug"            # 日志级别：debug|info|warn|error
logFile: "logs/enode.log"    # 日志文件路径
logRotate:                   # logFile 的大小上限；SIGHUP 重新打开日志文件
  maxSizeMB: 500             # 上限（MB）；-1 = 不限制（交给外部 logrotate）
  enabled: true              # true：轮转为 enode-<时间>.log；false：原地清空文件
  maxBackups: 1              # 保留的轮转文件数
  compress: false            # 用 gzip 压缩轮转文件

supportCrypt: true           # 是否启用协议混淆支持
requestCrypt: true           # 是否请求客户端使用混淆
requireCrypt: true           # 是否强制客户端必须混淆
auxiliarPort: false          # 是否声明额外端口能力
IPinLogin: false             # 登录流程中是否包含 IP 信息

tcp:
  port: 5555                 # TCP 主端口
  portObfuscated: 5565       # TCP 混淆端口（supportCrypt=true 时使用）
  maxConnections: 1000000    # 最大连接数
  connectionTimeout: 2000    # 连接建立阶段超时（毫秒）
  disconnectTimeout: 3600    # 空闲断开超时（秒）
  loginTimeout: 60           # 从接受连接到完成登录的秒数，不因收到数据而延长
  maxConnectionsPerIP: 32    # 每个地址（IPv6 按 /64）在两个 TCP 端口上的并发连接上限；0 = 关闭
  maxDialBacks: 4096         # 同时进行的登录回拨上限；超出时登录立即获得 LowID；0 = 关闭（docs/reconnect-storms.md）
  allowLowIDs: true          # 是否允许 LowID 客户端
  minLowID: 1                # LowID 分配最小值
  maxLowID: 16777215         # LowID 分配最大值

udp:
  port: 5559                 # UDP 主端口（tcp.port + 4）
  portObfuscated: 5567       # UDP 混淆端口；须为 tcp.port + 12 才能完成 crypt-ping（见 docs/server-udp-crypt-ping.md）
  portGossip: 5569           # 服务器间混淆通信的源端口 / 对外公布的 portUDPOBF；tcp.port + 14，独立套接字，启用 gossip 时需放行（见 docs/server-gossip.md）
  getSources: true           # 允许 UDP 来源查询
  getFiles: true             # 允许 UDP 文件查询
  serverKey: 0               # 0：客户端 UDP 混淆密钥由自动生成并保存在 data/udp.secret 的 128 位密钥派生；非 0：旧式 32 位密钥（见 docs/server-udp-crypt-ping.md）
  rateLimitPerIPPerMinute: 120 # 每个地址（IPv6 按 /64）每分钟的 UDP 搜索和来源请求数；0 = 关闭

files:                       # 每个客户端的发布上限（见 docs/server-client-communication.md）
  softLimit: 10000           # 每个客户端的不同文件数；超出的新文件被忽略，并向客户端发送一次警告；0 表示不限制
  hardLimit: 20000           # 每个 OP_OFFERFILES 数据包的文件数；达到后告知客户端原因并断开连接；0 表示不限制

ed3k:                        # ed3k 索引节点（见 docs/ed3k-index-node.md）；默认关闭
  enabled: false
  port: 0                    # UDP 端口；0 = 与 tcp.port 相同的端口号（ed3k 的端口规则）
  listen: ""                 # 绑定地址；"" = 双栈所有地址
  advertise: ""              # 公布链接中的 IPv4；"" = 服务器公布的 IP
  advertiseIPv6: ""          # 链接中的 IPv6；"" = ipv6.dynIp6（若为具体地址）
  keyFile: "data/ed3k.key"   # Ed25519 节点密钥，首次启动时生成；节点 ID 由它派生
  network: ""                # 测试网络或封闭网络的名称；"" = 公共 ed3k 网络
  nick: ""                   # 节点 Hello 中发送的昵称
  requestsPerMinute: 120     # 每个地址、每种记录、搜索/存储每分钟的 KadRequest 数；超出则 BUSY
  recordLifetimeHours: 168   # 接受的 KEYWORD/NOTE 记录最长有效期（小时），24 至 168；客户端签名为 7 天
  limits:
    maxConnections: 50000    # 连接总数
    connectionsPerHost: 256  # 每个 IPv4 /32 或 IPv6 /64
    connectionsPerSite: 1024 # 每个 /24 或 /48
    newPerHostPerMinute: 120 # 每个地址每分钟的新连接数
    relayLeaves: 1024        # 打洞中转预留总数
    relayPerHost: 8
    relayPerSite: 32
    recordsPerHost: 50000    # 一个地址在所有文件上可存储的记录数
    recordsPerSite: 200000
    maxRecords: 50000000     # 存储中的记录总数；超出则 BUSY
  bridge:
    enabled: true            # 将通过 TCP 测试的 ed3k 节点列为 eD2K 来源（会发起外连 TCP）；需开启 ed3k.enabled
    maxPerAnswer: 20         # 每个 OP_FOUNDSOURCES 最多加入的 ed3k 来源
    tcpTestMinutes: 30       # TCP 测试结果的保留时间

natTraversal:
  enabled: true              # 是否启用 NAT 穿透服务
  port: 2004                 # NAT 穿透 UDP 端口
  ipv6: true                 # IPv6 打洞（双栈候选端点）；需 ipv6.enabled
  tcpWake: true              # 通过 TCP 唤醒已登录的目标（标志 0x200000，默认开启）
  lugdunumCallback: true     # Lugdunum LowID↔LowID 回调（0xA6/0x37，默认开启）
  holePunch: true            # 与 ed2k-server 相同的 LowID 打洞（TCP 0x60-0x62，默认开启）
  foreignCallback: true      # 为其他服务器的客户端回连（UDP 标志 0x100000，默认开启）
  foreignBurst: 10           # 每个源地址的外部回连请求突发上限……
  foreignPerMinute: 60       # ……之后每分钟上限（0 = 不限）
  registrationTTLSeconds: 90 # NAT 注册表项有效期（秒）

ipv6:                        # IPv6 双栈；整段省略即为仅 IPv4 行为
  enabled: true              # 接受 IPv6 登录并启用 v6 代码路径（默认 true）
  address: ""                # 显式 IPv6 绑定地址；"" 时由顶层 address 决定
  dynIp6: "auto"             # 对外 IPv6，"auto" 通过 testUrls6 探测，"" 则不通告
  publishSources: true       # 发布 IPv6 源并支持 OP_*_IPV6 操作码
  probeReachability: true    # 发布前先验证客户端 IPv6 可达
  callback: true            # 向 LowID 客户端提供 IPv6 回调（0x64/0x65，标签 0xAA）
  testUrls6:                 # 仅 dynIp6=auto 时使用，取第一个可用 IPv6（临时地址会换成稳定地址）
    - "https://v6.ident.me"
    - "https://api64.ipify.org"

admin:                       # 本机管理状态面板（仅标准库实现的 HTTP 页面）
  enabled: true              # 默认开启；整段省略也视为开启
  bindIP: "127.0.0.1"        # 仅回环地址；"0.0.0.0" / "::" 会在所有网卡上暴露
  port: 4560                 # HTTP 端口
  username: ""               # 非回环客户端的 Basic 认证；两者须同时设置或同时留空。
  password: ""               # 留空时，非本机客户端只能看到状态页

storage:
  engine: memory             # 存储引擎：memory | mysql | mongodb
  cleanup:                   # 过期清理离线客户端及其源
    enabled: true            # 开启周期性清理
    staleAfterHours: 48      # 离线多久后移除客户端
    intervalMinutes: 60      # 清理扫描的执行间隔
    keepZeroSourceFiles: true # 保留最后一个源离线的文件（默认 true）
    zeroSourceFileHours: 48  # 此类文件的保留时长（小时）；0 = 永久
    batchSize: 1000          # 每批删除的行数
  snapshot:                  # 将内存引擎索引持久化，跨重启保留
    enabled: false           # 默认关闭；仅对 memory 引擎生效
    file: "data/storage.gob" # 由服务端写入，故置于 data/ 下
    intervalMinutes: 15      # 快照重写间隔
    compress: true           # 对 gob 进行 gzip 压缩；读取时自动识别两种格式
  guard:                     # mysql、mongodb 与 Manticore 的快速失败（docs/storage-guard.md）
    opTimeoutMs: 10000       # 单条语句的截止时间，含等待连接池（mysql、mongodb）
    maxPending: 256          # 同时运行或等待连接池的操作数上限
    slotWaitMs: 1000         # 超过 maxPending 后最多等待空位的毫秒数（等待期间不发查询），之后以繁忙失败；-1 = 立即失败
    maxWaiting: 1024         # 同时等待空位的操作数上限；超出者立即失败
    failureThreshold: 5      # 连续超时/断连多少次后断路器打开
    openSeconds: 15          # 断路器打开期间拒绝一切操作（及登录）的时长，之后放行一次探测
  mysql:
    host: localhost          # MySQL 主机
    port: 3306               # MySQL 端口
    user: enode              # MySQL 用户
    pass: password           # MySQL 密码
    database: enode          # MySQL 数据库
    connections: 8           # MySQL 连接池上限
    deadlockDelay: 100       # 死锁重试基础等待（毫秒），每次重试翻倍并加随机抖动，共重试 6 次
    schemaFile: misc/enode.sql # 首次连接且表缺失时执行的 DDL
    dialect: mariadb         # 全文检索：mariadb（可移植）| mysql（ngram 子串）
  mongodb:
    host: 127.0.0.1          # MongoDB 主机（uri 为空时使用）
    port: 27017              # MongoDB 端口（uri 为空时使用）
    database: enode          # MongoDB 数据库名
    uri: ""                  # MongoDB 连接串；非空时优先
```

`address` 与 `dynIp` 的区别：
- `address` 决定服务端绑定监听在哪个本地地址/网卡。
- `dynIp` 决定向客户端通告的服务器 IP（用于客户端回连与 NAT 相关流程）。

MySQL 示例：

```yaml
storage:
  engine: mysql
  mysql:
    host: localhost
    port: 3306
    user: enode
    pass: password
    database: enode
    connections: 8
```

MongoDB 示例：

```yaml
storage:
  engine: mongodb
  mongodb:
    uri: mongodb://localhost:27017
    database: enode
```

## 安装与更新

将 [`update.sh`](https://github.com/ModderMule/eNode-go/releases/latest/download/update.sh)
下载到一个空目录并运行 `bash update.sh`。参数会原样传给 enode，例如 `bash update.sh -daemon`
在后台启动，或 `bash update.sh -config config.yaml` 使用其他配置文件。
它会为当前平台安装最新版本，之后再次运行即可更新。

`bash update.sh --autoupdate [小时数] [enode 参数...]` 会让脚本持续在终端中运行：先启动 enode，
然后每隔指定小时数（默认 24）检查一次新版本，并按下文方式安装。Ctrl+C 会停止更新程序及其启动的
enode（Linux 和 macOS）。

如果 enode 已在该目录中运行，更新不会断开任何客户端：正在运行的服务器会把所有连接和索引移交给新的程序，由新进程继续服务（Linux 和 macOS）。手动执行 `kill -USR2 <pid>` 效果相同。详见 [docs/server-handoff.md](docs/server-handoff.md)。

## 构建与测试

元搜索契约模块（`enodemeta`）是一个 git 子模块，请使用 `git clone --recurse-submodules` 克隆，或在已有的检出目录中执行 `git submodule update --init`。需要 Go 1.25 或更高版本。

运行所有常规测试：

```bash
go test ./...
```

运行真实数据库集成测试（需要 Docker）：

```bash
ENODE_INTEGRATION=1 go test ./storage -run Dockertest -v
```

该测试会启动临时 MySQL 和 MongoDB 容器，初始化 schema/数据，并验证后端的端到端行为。

## 致谢

- David Xanatos

## 说明

- 原 Node.js 仓库与本仓库分离；当前目录是 Go 实现。
- 若 Docker 不可用，集成测试默认跳过（除非显式开启）。
