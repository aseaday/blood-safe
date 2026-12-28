# ADR 0007 · 可信侧能力委托（F04）

**状态**　已采纳（可信 Rust API 已实现并验证，见 [`src/delegation.rs`](../../src/delegation.rs) 与 [`tests/delegation_and_migration.rs`](../../tests/delegation_and_migration.rs)；Wasm 模块不直接持有委托句柄，YAML 暂不开放外部 `delegation` 字段）。

**背景**　多步骤业务或受控协作需要从父授权派生权限更窄、时效更短的子授权，同时必须保证权限不放大、预算不因反复派生而复制、祖先撤销立即失效整棵子树。

**决定**　在可信 Rust 侧实现 [`DelegatedGrant`](../../src/delegation.rs) 树节点：
- **权限严格缩窄（fail-closed）**：派生时校验 `requested_scope.is_subset_of(&parent.scope)`，请求任何父授权不具备的权限均直接拒绝且不扣减父预算。
- **预算守恒**：派生子授权时从父授权原子扣减并预留 `reserved_calls`（`parent.remaining -= reserved_calls`），保证总可用调用数永不高于初始额度。
- **单调时效与链深限制**：子截止时间取 `min(parent.deadline, now + ttl)`；最大委托深度硬限制为 `MAX_DELEGATION_DEPTH = 4`。
- **祖先撤销传播与来源回传**：任意子操作检查整条祖先链的撤销位，一旦祖先撤销则子树立即拒绝；子授权触发敏感读取时保守更新根来源集合 `root_sources`，防止借派生绕过 M1 信息流检查。

**比较与代价**　采用预算预先切分而非全局共享池，实现简单且避免跨子树争抢；代价是子授权未用完的预留额度不会自动返还父授权。

**证据与边界**　[`tests/delegation_and_migration.rs`](../../tests/delegation_and_migration.rs) 覆盖权限放大拒绝、预算守恒、链深上限、祖先撤销传播与根来源污染。跨租户委托和 Wasm 可见的委托令牌均不在当前边界内。
