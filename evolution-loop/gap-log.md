# 原语缺口清单（Gap Log）

本文件记录在用 `blood-safe` 复刻真实开源 CMS / ERP 过程中暴露的信任原语缺口。每条缺口均标明触发靶标、当前源码现状、最小原语设计方向及对应安全边界。

| ID | 状态 | 触发靶标/切片 | 当前基线现状 | 缺口与原语演进方向 | 涉及不变量/边界 |
|---|---|---|---|---|---|
| `GAP-001` | `resolved` (Iter 1, ADR 0008) | Target 1 / `S1-01` | 已在 `src/policy.rs`、`src/http.rs`、`src/abi.rs`、`src/runtime.rs`、`src/lib.rs`、`aegis-sdk` 落地 `capabilities.http` 与 ABI v3（`handle()->i32` + 5 个有界 HTTP 宿主原语 + 路由前门禁 + fail-closed 交付），Hermit `aegis-builder` 显式拒绝 | **ABI v3 结构化请求/响应入口**：支持有界线性内存请求输入（method/path/query/body）与一次性响应提交（status/body），零客体分配器攻击面，保持 ABI v1/v2 向后兼容 | `I01`, `I03`, `I04`, `I05`, Hermit 显式拒绝 |
| `GAP-002` | `open` | Target 1 / `S1-02`, Target 2 / `S2-02`, Target 3 / `S3-04` | `src/identity.rs` / `src/grant.rs` 仅绑定租户 `tenant` 与单调时代，无同租户内主体 `subject` / 角色 `roles` / 匿名态区分 | **Subject & RBAC 上下文原语**：可信宿主解析会话并向 Grant 绑定 `(tenant, subject_id, roles, auth_level)`，提供只读主体查询宿主函数，Wasm 不可伪造或篡改身份 | `I02`, 防越权与身份伪造 |
| `GAP-003` | `open` | Target 1 / `S1-02` | `src/secret.rs` 仅有 HMAC-SHA256，缺少面向用户认证的受控密码哈希校验与受控会话令牌签发/验证 | **受控认证凭据原语（Secret 扩展）**：在可信侧完成密码加盐派生/校验与签名令牌签发/验签（或由宿主认证中间件直接完成令牌校验），原始密钥与用户口令哈希不泄漏到 Wasm 或日志 | `F01`, 凭据脱敏审计 |
| `GAP-004` | `open` | Target 1 / `S1-03..S1-06` | `src/grant.rs` 仅硬编码 `orders.read` (`aegis_order_cents`)，无通用声明式资源 CRUD、唯一约束、条件查询、排序与分页 | **声明式通用 Data 原语**：在 Manifest 中声明资源集合、允许操作（`get`/`put`/`update`/`delete`/`query`）、索引过滤字段、租户/主体隔离规则与字段级权限；宿主编译为受限参数化 SQLite/内存执行，绝不开放任意 SQL | `I02`, `I03`, `I06`, `F03` |
| `GAP-005` | `open` | Target 1 / `S1-02`, `S1-04` | Wasm 侧无时间源与唯一标识源 | **受控时钟与单调 ID 原语**：宿主提供请求级/受限精度时间戳（`aegis_clock_now_ms`）与受控 ID 生成，避免隐蔽高分辨率计时侧信道 | 确定性、侧信道边界 |
| `GAP-006` | `open` | Target 2 / `S2-03`, `S2-05`, Target 3 / `S3-06` | `src/flow.rs` 仅有静态 `allow_sources` 污点门禁，无降级机制 | **受控信息流降级原语（Declassification）**：由可信宿主按 Manifest 策略执行字段白名单投影/脱敏发布，将高密来源安全降级为公开记录或受控外发载荷 | `F02`, 防止未批准外泄 |
| `GAP-007` | `open` | Target 2 / `S2-04`, Target 3 / `S3-06` | `src/storage.rs` 协议限制单次缓冲 ≤ 4096 B，缺少前缀列举与大对象分片/句柄 | **大对象 Storage 扩展**：支持条件写入、前缀列举与有界分片/流式句柄传输，维持原子配额预留、回滚与来源标签继承 | `F03`, `I05` |
| `GAP-008` | `open` | Target 3 / `S3-02..S3-05` | 尚无跨多条记录/多集合的原子事务与乐观并发控制 | **原子事务与乐观锁 Data 扩展**：支持有界事务批次或 CAS 版本条件写（`expected_version`），确保库存扣减、订单与账本原子提交/回滚，计费与审计一致 | `I03`, `I06`, 账实一致 |
