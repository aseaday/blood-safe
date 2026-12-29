# 02 威胁模型与可信计算基

## 保护对象与对手

保护其他租户的数据、部署授权、受限资源、可信宿主可执行的操作以及审计记录的交付顺序。将业务程序视为已被完全控制。它可以自制 Wasm、任意选择参数、导入未声明符号、利用启动阶段、反复请求资源、返回虚构数据或不返回。

当前信任部署者、宿主平台及其配置、审计与身份存储、编译和运行依赖。假设不可信程序无法直接控制这些实体。进程、虚拟机和代码校验分别覆盖不同风险，不能互相替代。

| 边界与输入 | 当前防线 | 仍需信任或解决 |
|---|---|---|
| AI 源码 → 构建环境 | 示例脚本重新生成包配置和链接列表 | Blood 和编译链在本机运行。未知工程的构建必须另行隔离，不能由运行时沙箱追溯保护 |
| 模块 → 解释器 | Wasmi 校验、固定导入、4 MiB 输入限制、fuel、内存和表限制 | 解释器、解析器与编译分配。fuel 不覆盖解析和全部宿主耗时 |
| 模块 → 数据源 | Grant 持有租户，调用只接收 i32 标识 | OrderStore 必须落实租户约束，任意自定义实现都属于可信代码 |
| 工作进程 → 父进程 | 固定帧、授权复核、调用配额和超时 | 父进程相信工作进程执行逻辑能完成协议。攻击者若取得原生权限，不能只依赖管道协议 |
| 客户 → 服务 | 系统对端 UID、0600 套接字、数据库绑定、跨请求限流与并发守卫（[`src/defense.rs`](../src/defense.rs)） | 同一 UID 下的本机应用不可区分；接入外部网络时需启用 `RequestAuthenticator`（签名/时间窗/防重放）与 TLS/mTLS |
| 外部请求 → 身份 | `RequestAuthenticator`（常数时间 HMAC-SHA256、时间窗、有界防重放 Nonce）+ `SessionRegistry` 单调映射时代 | 需要外部 KMS/OIDC 管理客户端密钥轮换 |
| 宿主 → 外部网络 | 目录白名单 + M1 信息流检查 + `EgressGuard`（仅 HTTPS、主机白名单、封禁私网/环回/云元数据 `169.254.169.254`/IPv4-mapped IPv6 与重定向限制） | 尚未内置真实 HTTP 客户端；对接真实外网时必须在 DNS 解析后、建连与每跳重定向前强制调用 `EgressGuard::validate_hop` |
| 模块 → 客户 | 结果是单个 i64，客户由服务入口确定 | 整数也能编码信息，不能自动证明结果可安全公开 |
| 运行环境 → 审计 | 服务写库失败不交付成功结果 | 管理员可修改数据库，失败请求未必留有持久记录。日志包含身份元数据 |
| Builder / 服务 → 镜像与模块 | 限定特性、固定内核提交、校验引导器摘要、`aegis serve` 启动锁定 Wasm SHA-256（磁盘掉包即拒绝）、`release.json` 摘要与 HMAC-SHA256 签验 | 离线私钥托管与非对称公钥验签（如 Ed25519）留待生产部署环境集成 |

## 可信计算基按性质划分

数据隔离依赖策略解析、授权、宿主接口、身份映射、数据适配器和实际执行边界。原生模式还依赖父子进程、内核与 SQLite。Hermit 模式依赖嵌入的运行时、被链接的内核组件、引导链和虚拟机平台（无需也不依赖 Linux `seccomp`，由编译期裁剪 + 虚拟机边界替代）。构建正确性还依赖 Rust、Blood、构建脚本、依赖源码与编译环境。

SDK 可被绕过。它帮助开发者生成与策略匹配的程序，不能成为唯一授权点。对“任意已接受的 Wasm 不突破授权”这项性质，可以允许业务编译器给出任意模块，前提是构建环境本身未被污染。

## 已知边界

- 订单读取限制在租户层面。同一租户内的任意订单号都可被请求。当前没有逐用户、逐记录或字段策略。
- `aegis serve` 已在启动时校验并锁定模块 SHA-256，防止磁盘掉包；但仍以单进程顺序处理连接，生产高并发场景需叠加前置反向代理/多实例与外部 TLS 终止。
- 原生工作进程默认处于 `Production` 模式（强制 `compute.isolate: true`，见 #18）；仅显式传入 `--dev-no-isolate` 时允许开发降级。Hermit 正式目标直接由编译期内核裁剪与虚拟机边界提供强隔离，不依赖 Linux `seccomp`。
- 尚不覆盖微架构、时间与资源侧信道、管理员篡改、底层漏洞或已失陷的虚拟机管理程序。没有端到端机密性证明。

新增任何可观察出口时，重新评估数据来源、目的地、错误、重试、日志和时序，参见[信息流控制](07-information-flow.md)。外部抗攻击对抗测试见 [`tests/external_defense.rs`](../tests/external_defense.rs)。

## 真实出站网络适配器职责与预算语义（#17）

- **适配器职责（[`GuardedHttpNetworkAdapter`](../src/network.rs)）**：
  1. `Grant::network_call` 先执行清单目录授权与 M1 信息流检查（未通过时直接拒绝、**不扣减**预算且不调用适配器）；
  2. 适配器对每一跳（初始请求及 `301/302/303/307/308` 重定向）执行 `HostResolver` 解析 → `EgressGuard::validate_hop`（仅允许 `https://`、白名单主机、公网 IP，拒绝回环/私网/链路本地/云元数据/IPv4 映射私网 IPv6 与超限重定向）→ 直连已校验的 `SocketAddr`（防止二次解析 DNS Rebinding）；
  3. 发送任何 HTTP 请求字节前强制执行 `TlsHandshakeCheck::verify`（证书链有效、未过期、RFC 6125 主机名/SAN 匹配）；
  4. 全程强制总超时 `timeout` 与响应体上限 `max_response_bytes`。
- **失败时的预算行为**：进入适配器后的失败（SSRF 拦截、重定向越界、TLS 证书/主机名校验失败、超时、超大响应）**仍消耗 1 次 `network_remaining` 与 1 次 `host_calls` 预算**，防止恶意模块借失败反复探测内网或耗时重试（见 [`tests/network_egress_adapter.rs`](../tests/network_egress_adapter.rs)）。

## 有界并发、队列与过载保护（#20）

- **服务内并发控制器（[`BoundedConcurrencyPool`](../src/defense.rs)）**：同时接入原生 `aegis serve`（并发工作线程 + 默认 `max_concurrent=8, max_queue_depth=16, queue_timeout=250ms`）与 `HttpGatewayServer::with_concurrency_pool`。
- **过载返回值与指标**：
  - 原生服务过载立即返回首字节 `2`（`aegis query` 报告 `service overloaded`）并输出结构化 JSON 指标；HTTP 网关返回 `503 Service Unavailable`（`{"error":"overloaded"}`）。
  - `ConcurrencyMetrics` 持续暴露 `in_flight`、`queued`、`max_observed_in_flight`、`max_observed_queued`、`accepted`、`completed`、`rejected_queue_full`、`rejected_queue_timeout`。
  - `PoolPermit` 通过 RAII `Drop` 释放并发许可并唤醒等待队列，确保客户端断开、处理失败或线程 panic 路径均不泄漏许可（见 [`tests/concurrency_overload.rs`](../tests/concurrency_overload.rs)）。

## SQLite 审计持久性、访问控制与篡改检测（#21）

- **可信管理员边界与访问控制（[`SqliteAuditLog`](../src/audit.rs)）**：
  - 仅宿主机运行用户与受控审计运维主体拥有 SQLite 文件读写权限；文件创建后强制设置为 `0600`，开启 `PRAGMA journal_mode = WAL` 与 `PRAGMA synchronous = FULL` 保障断电/重启持久性，并附带 `BEFORE UPDATE/DELETE` 只追加触发器。
  - **字段最小化**：仅记录 `seq`、`ts_ms`、`request_id`、`application`、`actor`、`tenant`、`event`、`outcome`、`prev_hash`、`entry_hash`，绝不写入原始密钥、密码、令牌或业务敏感载荷。
  - **保留周期**：本地 SQLite 建议按天/月归档轮转（归档完成后以新链检查点锚定历史），长期留存交由只追加异地归档存储。
- **可检测的篡改范围与异地只追加归档（`AuditArchiveSink`）**：
  - **仅靠本地哈希链**（`verify_integrity(None)`）：可检测任意历史字段修改、中间行删除或顺序篡改（即使恶意管理员先删除了 SQLite 触发器）。
  - **配合异地只追加归档检查点**（`verify_integrity(Some(checkpoint))`）：还可检测本机管理员对**尾部记录的截断（Tail Truncation）**或**整库回滚/替换**。
- **归档中断、丢失窗口与恢复流程**：
  - `ArchiveMode::StrictFailClosed`：异地归档不可用时直接拒绝写入（未归档窗口恒为 0）。
  - `ArchiveMode::LocalDurableWithAlert`：本地 SQLite 仍持久落盘，同时递增 `archive_alerts()` 告警计数并通过 `unarchived_window()` 精确暴露 `(archived_seq, local_last_seq)` 丢失/滞后窗口；归档恢复后调用 `flush_pending_archive()` 按序补发直至窗口归零（见 [`tests/audit_durability_tamper.rs`](../tests/audit_durability_tamper.rs)）。

## 不可信构建隔离与发布制品来源验证（#22）

- **构建隔离边界（[`scripts/blood-build.sh`](../scripts/blood-build.sh)）**：
  - 设置 `umask 077`，仅允许在临时隔离目录 `$stage`（独立 `HOME` 与 `TMPDIR`）内写入构建产物；
  - 对不可信 `blood check` / `blood test` / `blood build` 使用 `env -i` 白名单执行，剥离宿主机凭据（`GH_TOKEN`、`OPENAI_API_KEY`、`AWS_*`、`SSH_AUTH_SOCK` 等），并封堵代理变量；在支持用户与网络命名空间的 Linux 宿主机上自动（或在 `AEGIS_BUILD_ISOLATE_NET=1` 时强制 fail-closed）通过 `unshare -r -n` 阻断构建期外联。
  - 若宿主机内核不支持非特权命名空间（如受限容器），构建记录会如实写入 `"network_restricted": false`，外部 CI 需在无网容器/隔离构建机中执行；`DeploymentVerificationPolicy::production()` 会默认拒绝 `network_restricted == false` 的来源记录。
- **构建来源记录、签名与部署验证流程（[`src/release.rs`](../src/release.rs)）**：
  1. 构建完成输出 `BuildProvenance`（`provenance.json`），记录 `application`、`source_rev`、`source_dirty`、`manifest_sha256`、`wasm_sha256`、`toolchain`（`rustc_version`、`cargo_version`、`blood_version`、`cargo_lock_sha256`）及 `isolation` 标志；
  2. 离线发布签名环节使用受控签名密钥分别对 `ReleaseRecord`（`release.json`）与 `BuildProvenance`（`provenance.json`）签名；
  3. 部署阶段通过 `verify_release_bundle_with_provenance` / `ReleaseStore::stage_verified_provenance` / `ReleaseStore::activate_verified_provenance` 逐项验证：来源文件存在、签名有效、源码洁净且经隔离构建、`manifest.yaml` / `module.wasm` / `Cargo.lock` 摘要与 `release.json` 及 `provenance.json` 双向一致；任一条件不满足即 fail-closed 拒绝上线（见 [`tests/build_provenance.rs`](../tests/build_provenance.rs)）。

