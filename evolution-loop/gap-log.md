# 原语缺口清单（Gap Log）

本文件记录在用 `blood-safe` 复刻真实开源 CMS / ERP 过程中暴露的信任原语缺口。每条缺口均标明触发靶标、当前源码现状、最小原语设计方向及对应安全边界。

| ID | 状态 | 触发靶标/切片 | 当前基线现状 | 缺口与原语演进方向 | 涉及不变量/边界 |
|---|---|---|---|---|---|
| `GAP-001` | `resolved` (Iter 1, ADR 0008) | Target 1 / `S1-01` | 已在 `src/policy.rs`、`src/http.rs`、`src/abi.rs`、`src/runtime.rs`、`src/lib.rs`、`aegis-sdk` 落地 `capabilities.http` 与 ABI v3（`handle()->i32` + 5 个有界 HTTP 宿主原语 + 路由前门禁 + fail-closed 交付），Hermit `aegis-builder` 显式拒绝 | **ABI v3 结构化请求/响应入口**：支持有界线性内存请求输入（method/path/query/body）与一次性响应提交（status/body），零客体分配器攻击面，保持 ABI v1/v2 向后兼容 | `I01`, `I03`, `I04`, `I05`, Hermit 显式拒绝 |
| `GAP-002` | `resolved` (Iter 2, ADR 0009) | Target 1 / `S1-02`, Target 2 / `S2-02`, Target 3 / `S3-04` | 已落地 `SubjectContext`、`capabilities.identity`（只读 `aegis_identity_subject`/`roles`）与 HTTP 路由 `auth: public\|optional\|required` 网关前门禁，Hermit Builder 显式拒绝 | **Subject & RBAC 上下文原语**：可信宿主解析会话并向 Grant 绑定不可伪造的 `(tenant, subject_id, roles)`，Wasm 仅可按策略只读查询 | `I02`, 防越权与身份伪造 |
| `GAP-003` | `resolved` (Iter 2, ADR 0009) | Target 1 / `S1-02` | 已扩展 `src/secret.rs`、`Grant` 与运行时支持 `password_auth`（租户隔离加盐 PBKDF2-HMAC-SHA256 与常量时间校验）及角色白名单受限 `token_issuers`（HMAC-SHA256 签发/网关验签） | **受控认证凭据原语（Secret 扩展）**：原始密钥、pepper 与用户明文密码绝不离开宿主或进入日志；恶意 Wasm 无法签发超白名单角色 | `F01`, 凭据脱敏审计 |
| `GAP-004` | `resolved` (Iter 3, ADR 0010) | Target 1 / `S1-02..S1-06` | 已在 `src/data.rs`、`src/policy.rs`、`src/abi.rs`、`src/grant.rs`、`src/runtime.rs`、`aegis-sdk` 落地 `capabilities.data`（具名集合、5 项正交操作、唯一约束、白名单过滤分页、`owner_scoped` 宿主强校验、CAS 乐观锁，内存+参数化 SQLite 双后端），Hermit Builder 显式拒绝 | **声明式通用 Data 原语**：全参数化受限集合 CRUD 与分页查询，绝不暴露任意 SQL，每次读取打上 M1 `TenantData` 污点 | `I02`, `I03`, `I04`, `I06`, `F03`, Hermit 显式拒绝 |
| `GAP-005` | `resolved` (Iter 2, ADR 0009) | Target 1 / `S1-02`, `S1-04` | 已落地 `src/clock.rs`（`SystemClock` / `FixedClock`）、`capabilities.clock`（硬下限 `resolution_ms >= 100`）与 `aegis_clock_now_ms() -> i64` | **受控粗粒度时钟原语**：按 `resolution_ms` 向下取整，抑制高精度计时侧信道并支持确定性测试时钟 | 确定性、侧信道边界 |
| `GAP-006` | `open` | Target 2 / `S2-03`, `S2-05`, Target 3 / `S3-06` | `src/flow.rs` 仅有静态 `allow_sources` 污点门禁，无降级机制 | **受控信息流降级原语（Declassification）**：由可信宿主按 Manifest 策略执行字段白名单投影/脱敏发布，将高密来源安全降级为公开记录或受控外发载荷 | `F02`, 防止未批准外泄 |
| `GAP-007` | `open` | Target 2 / `S2-04`, Target 3 / `S3-06` | `src/storage.rs` 协议限制单次缓冲 ≤ 4096 B，缺少前缀列举与大对象分片/句柄 | **大对象 Storage 扩展**：支持条件写入、前缀列举与有界分片/流式句柄传输，维持原子配额预留、回滚与来源标签继承 | `F03`, `I05` |
| `GAP-008` | `open` | Target 3 / `S3-02..S3-05` | 尚无跨多条记录/多集合的原子事务与乐观并发控制 | **原子事务与乐观锁 Data 扩展**：支持有界事务批次或 CAS 版本条件写（`expected_version`），确保库存扣减、订单与账本原子提交/回滚，计费与审计一致 | `I03`, `I06`, 账实一致 |
