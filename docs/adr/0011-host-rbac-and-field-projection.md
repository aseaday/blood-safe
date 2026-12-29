# ADR 0011：宿主强制 RBAC 门禁与 Data 字段级读投影

## 状态

已采纳（原生运行时、HTTP 网关与声明式 Data 原语落地；Hermit `aegis-builder` 沿用既有策略对 `capabilities.http` / `capabilities.data` 显式拒绝）。

## 背景与问题

在将 `TryGhost/Ghost`（Admin API vs Public Content API）复刻到 `blood-safe` 时，仅靠 `http.routes[].auth: public|optional|required` 与 `data.collections[].owner_scoped` 存在两类无法单靠不可信 Wasm 业务代码解决的信任边界缺口（`GAP-009`）：

1. **角色级路由与集合越权**：普通已登录成员（如 `role: member`）持有合法令牌，但绝不应触发管理员路由（`/ghost/api/admin/*`），更不应在 Wasm 被恶意替换时通过 `aegis_data_*` 读写 `draft_posts` 或 `members` 集合。
2. **字段级机密泄漏（过度读取）**：即使 Wasm 被允许读取某集合，若该集合中存有内部字段（如 `internal_notes`、`mobiledoc`、`password_hash`、`note`），把完整 JSON 返回进 Wasm 线性内存后再指望 Wasm 自己过滤违反 `I01`（不可信客体假设）——恶意 Wasm 可将整个记录原样输出。

## 约束

- 绝不放开 WASI、原始 SQL、任意 Socket 或让 Wasm 自报身份/角色。
- 保持 ABI v1 / v2 / v3 现有导入签名与全部既有样例零破坏（新清单字段全部可选、默认空）。
- 禁止通过 `filter_fields` 侧信道枚举被 `readable_fields` 隐藏的字段。

## 决定

1. **HTTP 路由角色门禁（`capabilities.http.routes[].required_roles`）**：
   - 清单路由支持可选 `required_roles: [role1, ...]`（最多 16 个合法角色名）。
   - 解析期强制约束：声明了非空 `required_roles` 的路由必须显式设置 `auth: required`（拒绝 `public`/`optional` 组合）。
   - `HttpGatewayServer` 在验证令牌后、**实例化 Wasm 之前**校验 `SubjectContext::roles()` 是否命中 `required_roles`；未命中直接返回 `403 {"errors":{"role":["forbidden"]}}` 且零 Wasm 执行。`Grant::handle_http` 同样在直调路径复查该约束。
2. **Data 集合角色门禁（`capabilities.data.collections[].allowed_roles`）**：
   - 清单集合支持可选 `allowed_roles: [role1, ...]`（最多 16 个合法角色名）。
   - 非空时，`Grant` 在 `data_get`/`insert`/`update`/`delete`/`query` 入口、**进入后端与扣减调用前**校验调用者 `SubjectContext` 至少拥有一个允许角色；匿名或低权会话直接 fail-closed 拒绝（后端访问计数为 0）。
3. **宿主字段级读投影（`capabilities.data.collections[].readable_fields`）**：
   - 清单集合支持可选 `readable_fields: [field1, ...]`（最多 64 个合法字段名）。
   - 防侧信道解析约束：当 `readable_fields` 非空时，该集合声明的所有 `filter_fields` 必须都包含在 `readable_fields` 中，防止恶意 Wasm 利用过滤条件探测隐藏字段的值。
   - 当 `readable_fields` 非空时，可信宿主在 `data_get` 与 `data_query` 返回字节写入 Wasm 线性内存前，强制将每个 JSON 对象裁剪为仅保留白名单键，私密字段永不进入客体内存。

## 负面影响与权衡

- `readable_fields` 为顶层 JSON 字段白名单投影，不尝试实现嵌套路径表达式，以保持可信计算基（TCB）极小且易于形式化审计。
- 需要跨集合改变可见性/信息流标签的“草稿发布”仍交由独立的受控降级原语（`GAP-006`）处理，与本 ADR 职责正交。

## 证据

- `tests/rbac_projection.rs`：覆盖清单合法性校验（含反侧信道 `filter_fields` 校验）、HTTP 网关 `401`/`403`/`200`（验证零 Wasm 执行）、`allowed_roles` 恶意 Wasm 替换（验证后端访问计数为 0）、`readable_fields` 恶意 Wasm 原始转储验证私密字段不出现在输出中。
- `blood-safe-conformance/evolution-loop/targets/02-ghost-cms-core/conformance/01_rbac_and_draft_isolation.hurl`：基于真实 Blood 编译的 Ghost CMS Core 端到端验证。
