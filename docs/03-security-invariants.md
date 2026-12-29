# 03 安全不变量与证据

研究目标是固定可信实现 T、部署策略 M 和环境假设 A 后，对于任意通过校验的程序 P 和任意满足约束的初始状态 s，所有受控状态转换仍满足 I。这里 I 是一组可检查的谓词。状态包括身份映射、请求授权、配额、宿主数据和已发生的受控事件。业务返回值本身不能证明 I。

## 当前性质清单

| 编号 | 必须保持的性质 | 执行位置 | 已有证据和适用条件 |
|---|---|---|---|
| I01 | 模块要求的每个导入都在允许集合中且类型匹配，入口和构造函数在 start 前检查 | [abi::check](../src/abi.rs)、[runtime](../src/runtime.rs) | [SDK 测试](../tests/sdk.rs)验证无效导出不消耗额度，[Builder 测试](../src/bin/aegis-builder.rs)覆盖未授权导入 |
| I02 | 每次数据读取的租户等于可信 Grant 的租户 | [grant](../src/grant.rs)、[service](../src/service.rs) | [运行时](../tests/runtime.rs)、[演化测试](../tests/evolution.rs)、[服务](../tests/service.rs)。假设适配器正确执行约束 |
| I03 | 对同一授权，进入数据源的尝试次数不超过 host_calls | Grant::read_order 的原子扣减 | 并发、未命中、start 与 query 共用预算、替换程序后重复调用。扣减后失败仍计费 |
| I04 | 已观察到撤销或过期的操作不得再访问数据源或交付刚读取的值 | Grant::time_left、读前读后检查、broker | [撤销与替换](../tests/evolution.rs)、[CLI 超时](../tests/cli.rs)。在途并发语义见[能力模型](04-capability-model.md) |
| I05 | 每个执行实例遵守配置的线性内存、表和 fuel 上限 | StoreLimits、Store::set_fuel | [内存、表上限（4096）和死循环测试](../tests/runtime.rs)。不涵盖整个宿主资源 |
| I06 | 原生服务只有在必要审计写入成功后才能交付成功结果 | [Audit、query、broker](../src/main.rs)、Database::log | [SQLite 失败测试](../tests/service.rs)。仅覆盖服务交付，不承诺每次故障都有日志 |
| I07 | 选择内核组件不能隐式开放额外宿主导入 | Builder 中的 plan 函数、abi::imports | [特性测试](../src/bin/aegis-builder.rs)和[镜像验证](../scripts/hermit-boot.py)。仅针对目前的特性组合 |

## 不能从这些性质推出什么

I02 允许已授权租户看到自己的订单。若同一程序还能向第三方发消息，I02 本身不能阻止其泄漏。I03 限定单个授权，重复调用便利函数 run 会重新签发。I06 表示成功交付依赖审计成功，逆命题不成立，客户端可能已断开。测试通过也不证明所有调度、所有程序都满足这些谓词。

## 扩展性质与当前证据（F01–F04）

| 编号 | 目标 | 当前实现与测试证据 | 剩余边界 |
|---|---|---|---|
| F01 | 原始密钥材料不得进入客体内存、业务响应或错误日志 | [`src/secret.rs`](../src/secret.rs)、[`tests/primitives.rs`](../tests/primitives.rs)、Hermit `commerce` 镜像 | 仅覆盖合成密钥与 HMAC-SHA256，外部 KMS 待后续接入 |
| F02 | 任意受控外发都具备目的地授权和独立的信息流许可 | [`src/flow.rs`](../src/flow.rs)、[`src/network.rs`](../src/network.rs)、[`tests/flow.rs`](../tests/flow.rs)、[`tests/primitives.rs`](../tests/primitives.rs) | 仅覆盖内存传输替身，未覆盖侧信道与真实外联 |
| F03 | 租户存储跨版本保持所有权、标签和额度 | [`src/storage.rs`](../src/storage.rs)（内存与 SQLite 持久后端）、[`src/migration.rs`](../src/migration.rs)、[`tests/phase5_persistence_identity_release.rs`](../tests/phase5_persistence_identity_release.rs) | Hermit 镜像内使用内存存储后端 |
| F04 | 派生权限至多与父权限相同，预算不因复制增加，撤销向子树传播 | [`src/delegation.rs`](../src/delegation.rs)、[`tests/delegation_and_migration.rs`](../tests/delegation_and_migration.rs) | 仅可信 Rust API，不向 Wasm 暴露委托句柄 |

每个新性质均附正例、拒绝例与可信观察点。有界穷举与差分验证见[验证计划](12-formal-verification.md)。

## F01 生产密钥版本管理与禁止回退边界（#16）

- 密钥引用按 `(tenant, purpose, operation, version)` 显式授权（[`SecretKeyRef`](../src/secret.rs)），最小生产密钥长度 32 字节。
- `ProductionSecretPolicy::require_backend(backend, allow_synthetic_dev=false)` 拒绝缺失后端以及任何 `is_synthetic() == true` 的内存测试密钥（如 `MemorySecretBackend`），禁止生产环境静默回退到测试密钥。
- `VersionedSecretBackend` 支持无中断轮换（旧版本降级为 `VerifyOnly`，新版本成为 `Active`）、显式停用（`Deactivated` 并内存清零 `fill(0)`）以及后端不可用 fail-closed；客体响应、错误消息与 `VersionedSecretAuditEntry` 审计均不包含原始密钥或明文口令（见 [`tests/secret_lifecycle.rs`](../tests/secret_lifecycle.rs)）。

## 各阶段宿主资源限制与全程超时（#19）

| 阶段 | 资源 / 耗时限制 | 执行方 | 配置方式 |
|---|---|---|---|
| **请求帧解析（HTTP / Unix IPC）** | Header ≤ 8 KiB / 64 行，Body ≤ `max_request_bytes`（≤ 64 KiB），Socket 读写超时绑定 `req_deadline` | `HttpGatewayServer` / `service.rs` | `capabilities.http.max_request_bytes`、`compute.timeout_ms` |
| **Wasm 解析与静态校验** | 模块体积 ≤ `MAX_MODULE_BYTES`（4 MiB），单表/单内存上限校验 | `abi::validate` + `worker::bounded` | 常量 `MAX_MODULE_BYTES`、`compute.memory_pages` |
| **实例化与客体执行** | 线性内存 ≤ `memory_pages × 64 KiB`，表项有界，指令 `fuel` 精确上限，宿主调用数 `host_calls` 原子预算 | `wasmi` `StoreLimits` + `Grant` | `capabilities.compute.{memory_pages,fuel,host_calls}` |
| **宿主 I/O 与后端阻塞取消** | 全程共享同一 `Grant::with_deadline(req_deadline)`（仅可收紧、不可延长）；`run_with_hard_deadline` 触发协作取消信号并在截止时间立即返回，拒绝迟到成功响应 | `Grant::time_left` / `defense::run_with_hard_deadline` / `GuardedHttpNetworkAdapter` | `capabilities.compute.timeout_ms`、`GuardedHttpConfig.timeout` |
| **工作进程回收** | `broker` 超时或异常返回后，`supervise` 立即 `child.kill()` + `child.wait()` 同步回收子进程（零僵尸）；Linux worker 另设 `RLIMIT_AS=512 MiB` 与 `RLIMIT_CORE=0` | `src/main.rs::supervise` + `src/isolation.rs` | `compute.isolate: true`、`compute.timeout_ms` |
