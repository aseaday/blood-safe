# ADR 0009 · Subject/RBAC 只读上下文、受控认证凭据与粗粒度时钟原语

**状态**　已采纳（原生运行时、SDK、HTTP 网关认证门禁与安全测试落地；Hermit 打包器对新增能力显式拒绝，避免静默降级）。

**背景**　复刻 RealWorld Conduit（`S1-02`）及后续 Ghost / InvenTree / Crater 时，应用需要：
1. 区分同一租户内的匿名访客与已认证用户主体及角色（`GAP-002`）；
2. 在不把签名密钥或密码加盐 pepper 暴露给不可信 Wasm 的前提下，完成用户口令哈希/验证与会话令牌签发/校验（`GAP-003`）；
3. 获取当前时间戳用于令牌过期与业务记录的 `createdAt`/`updatedAt`（`GAP-005`）。

若直接把原始 `Authorization` Header、签名密钥或纳秒级时钟暴露给 Wasm，将破坏最小权限（I02/F01）并扩大越权与计时侧信道攻击面。

**决定**　在不破坏 ABI v1/v2 及既有 ABI v3 路由契约的前提下，新增三项最小可信原语：

1. **Subject / RBAC 只读身份上下文（`capabilities.identity`）**
   - 宿主在 [`Grant`](../../src/grant.rs) 上可绑定不可变的 `SubjectContext { subject_id, roles }`，只能由可信宿主（如 HTTP 网关令牌校验器）构造。
   - `capabilities.http.routes[]` 增加可选字段 `auth: public | optional | required`（默认 `public`）：
     - `required`：HTTP 网关在启动 Wasm **之前**强制校验 `Authorization: Token <tok>`（或 `Bearer <tok>`），缺失或非法令牌直接返回 `401`（不实例化 Wasm、零 fuel/host_calls 消耗）；
     - `optional`：无令牌以匿名态执行；若携带了非法/过期/跨租户令牌，直接拒绝 `401`（防止伪造降级）。
   - Manifest 显式声明 `capabilities.identity: { read: [subject, roles] }` 后开放只读导入：
     - `env.aegis_identity_subject(out_ptr, out_cap) -> i32`（匿名返回 `0`）
     - `env.aegis_identity_roles(out_ptr, out_cap) -> i32`（逗号分隔角色名，匿名或无角色返回 `0`）

2. **受控密码认证与角色受限令牌签发（`capabilities.secrets` 扩展）**
   - 在现有 `operations`（HMAC-SHA256）基础上增加两个可选字段：
     - `password_auth: bool`（默认 `false`）：开放 `env.aegis_secret_password_hash(password_ptr, password_len, out_ptr, out_cap) -> i32` 与 `env.aegis_secret_password_verify(password_ptr, password_len, hash_ptr, hash_len) -> i32`（返回 `1` 匹配 / `0` 不匹配）。宿主使用租户隔离合成 pepper + 随机盐 + 迭代 PBKDF2-HMAC-SHA256 与常量时间比较；明文与 pepper 不进日志。
     - `token_issuers: [{ name, ttl_seconds, allowed_roles }]`（默认空）：开放 `env.aegis_secret_token_issue(issuer_ptr, issuer_len, subject_ptr, subject_len, roles_ptr, roles_len, out_ptr, out_cap) -> i32`。宿主强制校验：
       1. `issuer` 在策略白名单中；
       2. `subject` 非空且合法；
       3. 请求的每个角色都必须在 `allowed_roles` 白名单内（阻止恶意 Wasm 提权签发 `admin` 等未授权角色）；
       4. 令牌绑定当前 `Grant` 的 `tenant`、`issuer`、`subject`、`roles`、签发时间与截止时间，使用租户隔离密钥做 HMAC-SHA256 签名。
   - HTTP 网关验签时强制要求签名有效（常量时间比较）、**租户一致**、密钥未撤销、且当前受控时钟未超过过期时间。

3. **受控粗粒度时钟（`capabilities.clock`）**
   - Manifest 显式声明 `capabilities.clock: { resolution_ms: 1000 }`（硬下限 `100 ms`，上限 `60000 ms`，默认 `1000 ms`），向下取整到 `resolution_ms` 倍数，抑制高精度微架构定时侧信道。
   - 开放 `env.aegis_clock_now_ms() -> i64`，受 `Grant::time_left()` 与 `host_calls` 预算限制，并支持宿主注入确定性 `ClockBackend` 用于测试。

**负面影响与边界**　
- 本轮仍使用内存合成密钥后端（`MemorySecretBackend`），生产级 KMS 托管与密钥轮换留待后续。
- 令牌默认无状态（靠 TTL 过期与密钥撤销失效），单令牌黑名单撤销留待持久化存储集成后按需补充。
- `aegis-builder` 对使用 `capabilities.identity`、`capabilities.clock`、`password_auth` 或 `token_issuers` 的清单显式拒绝 Hermit 打包，避免静默降级。

**证据与重审条件**　由 `tests/auth_primitives.rs`、`aegis-builder` 单测与 `blood-safe-conformance/evolution-loop/targets/01-realworld-cms` Blood `GET /api/user` 端到端测试验证。后续引入外部 OIDC/KMS 或多租户联合认证时重审本记录。
