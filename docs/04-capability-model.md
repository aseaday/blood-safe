# 04 能力与请求生命周期

## 当前对象

[Manifest](../src/policy.rs)表达部署层的最大允许范围。[Grant](../src/grant.rs)在受信任的 Rust 调用方中创建，绑定不可由 Wasm 选择的租户、数据源、单调时钟截止时间、撤销位和剩余调用数。Wasm 持有已链接的函数入口，拿不到 Grant 的指针、租户参数、数据库连接或委托句柄。

一次读取得以进入数据源，要求以下条件同时成立。

1. 构建结果支持订单组件，清单允许 orders、read、tenant。
2. Wasm 导入是允许的模块、名称与签名。业务可以完全不导入读取函数。
3. 调用检查未观察到撤销，剩余时间可用，原子扣费成功。
4. 数据源以 Grant 中的租户作为过滤条件。SQLite 还要再次匹配 UID 绑定。

第 4 步的授权缺失可能在进入数据源后才发现，因此仍会消耗本次调用数。

## 状态转换

```mermaid
stateDiagram-v2
    [*] --> Active: 可信调用方签发
    Active --> Active: 扣费后仍有次数
    Active --> Exhausted: 最后一次扣费成功
    Active --> Expired: 到达时间上限
    Active --> Revoked: revoke
    Exhausted --> Revoked: 请求结束
    Exhausted --> Expired: 到达时间上限
    Expired --> [*]
    Revoked --> [*]
```

图为语义模型。代码使用原子变量和时间比较，不保存状态枚举。初始额度为零时直接视为 Exhausted。它仅禁止继续进行受控读取，纯计算仍可完成。已耗尽的授权不能自行恢复。服务请求结束后撤销，库调用者可选择复用同一 Grant。

| 调用路径 | 可复用部分 | 每次重置部分 |
|---|---|---|
| Grant::run 多次 | 身份、数据、剩余次数、截止时间、撤销位 | Wasmi 实例、线性内存、表、fuel |
| 顶层 run | 由调用者传入相同的策略和数据也可以 | Grant 和 Wasmi 状态全部新建 |
| 服务的新连接 | 进程启动时的策略快照 | UID 查找、数据库连接、Grant、工作进程 |

## 并发和失败语义

调用计数使用原子检查与减一。八个线程争夺一个额度时只有一个能扣费成功。读取前后检查时间及撤销状态。没有将检查、数据库访问和外部交付包在同一事务内。若撤销正好发生在检查之后，操作可能已在执行，已经交付的数据不能追回。当前没有严格的线性化撤销证明。

SQL 采用 UID 和原租户作为条件。当前行不存在或改绑时拒绝，行存在而该租户无相应订单时返回 -1。对于需要区分“删除后按原值重建”的场景，可信侧可通过 [`SessionRegistry`](../src/identity.rs) 为每次绑定分配单调递增的 `mapping_version` 并经 `Grant::with_session` 绑定，老时代授权会在改绑或重建后立即失效（见 [`tests/phase5_persistence_identity_release.rs`](../tests/phase5_persistence_identity_release.rs)）。

## 可信侧委托（F04）

YAML 清单不接受 `delegation` 字段，Wasm 也不持有委托句柄。可信 Rust 侧已实现 [`DelegatedGrant`](../src/delegation.rs)（[ADR 0007](adr/0007-delegation.md)），强制执行权限严格缩窄、截止时间取最早值、从父授权原子切分预算（禁止复制放大）、链深上限（≤ 4）、祖先撤销向整棵子树传播以及子读取保守污染根来源集合。回归见 [`tests/delegation_and_migration.rs`](../tests/delegation_and_migration.rs)。

## 跨入口身份绑定与撤销规则（#15）

| 入口 | 可信身份来源 | `RequestAuthenticator` 适用条件 | 演示 vs 生产配置 |
|---|---|---|---|
| **原生服务（`aegis serve`）** | Unix 套接字内核对端凭据（`SO_PEERCRED` / `getpeereid`）经 SQLite `principals(uid -> tenant)` 解析 | 仅在跨机/不可信网络接入原生服务前作为外层签名与防重放网关使用；本机 Unix 域套接字直接信赖内核对端 UID | 演示可用本地单文件 SQLite；生产须保护 UID 分配与文件权限 `0600` |
| **HTTP 网关（`HttpGatewayServer`）** | 路由 `auth: required/optional` 经 `SecretBackend::verify_token` 验证令牌生成 `SubjectContext(subject_id, roles)`；挂载 `with_session_resolver` 后再经 `SubjectSessionResolver` 绑定租户与单调 `mapping_version` | 面向外部无状态 API 客户端时，可与 `RequestAuthenticator`（HMAC-SHA256 + 时间窗 + 有界防重放 nonce 缓存）组合使用 | 演示可用内存 `SessionRegistry`；生产须挂载持久化 `SqliteSessionRegistry` 并在重启后保持撤销与版本号单调 |
| **CLI / Hermit 测试台** | `AuthSource::TrustedCli` / `AuthSource::HermitHarness` | 仅用于离线开发、回归基准与可信运维工具 | 绝不直接暴露给不可信外部调用方 |

### 撤销、映射变更与重启语义

- **在途请求（In-flight）**：`Grant::with_session` 在每次受控宿主调用与最终响应交付前调用 `SessionVerifier::verify`（原生 `Database::lookup` 在同一 SQL 语句中复查 `principals(uid, tenant)`）。映射变更或撤销后，在途请求的下一步宿主调用立即 fail-closed。
- **映射变更（Rebind）**：将主体从 `tenant-a` 改绑到 `tenant-b`，或解绑后重新绑定回 `tenant-a`，均会严格递增单调 `mapping_version`，旧 `SessionContext` 永久失效。
- **重启持久化**：`SqliteSessionRegistry` 在 `PRAGMA synchronous = FULL` 下持久化 `aegis_session_meta.next_version` 与 `aegis_principal_bindings`；服务重启后已撤销主体与旧版本号会话持续被拒收（见 `tests/identity_unification.rs`）。
