# 12 形式化验证计划

**状态：已完成双轨验证——（1）独立 Verus 机器检查证明（[`verification/verus/grant_core.rs`](../verification/verus/grant_core.rs)，`Verus 0.2026.12.27.fb52791`，`11 verified, 0 errors`）；（2）纯参考状态机模型 [`src/model.rs`](../src/model.rs) 的 9,330 个可达状态有界穷举及与真实 `Grant` + Wasmi 运行时的差分对照测试（[`tests/formal_model.rs`](../tests/formal_model.rs)）。** 普通 `cargo build` / `cargo test` 不依赖 Verus 工具链。

## 安全命题的边界

设 M 为部署策略，T 为固定可信实现，P 为任意通过准入的模块，A 为环境假设。s 是所有受控状态的快照，trace 是按顺序记录的可信事件。对任意满足初始约束的 s 和允许的 P，目标是每个可达前缀都保持 [I01 至 I07](03-security-invariants.md) 中明确建模的性质。

```text
Init(M, s)                       ⇒ Inv(M, s)
Inv(M, s) ∧ Step(T, M, s, e, s') ⇒ Inv(M, s')
Inv(M, s) ∧ Replace(P, P')       ⇒ Inv(M, s)  当替换不修改可信状态时
```

如果替换动作包含迁移、重新授权或数据复制，就需要独立的转移关系。若目标改为证明不泄漏信息，单条轨迹的归纳性质通常不够，需要比较不同秘密输入下的可观察行为，并为获准披露定义例外。

## 已完成机器检查的证明核心

[`verification/verus/grant_core.rs`](../verification/verus/grant_core.rs) 建模了 `GrantCore`（`tenant_id`、`allowed`、`initial`、`deadline_ms`、`now_ms`、`remaining`、`revoked`、`tainted_orders`、`backend_reads`、`deliveries`、`active_module_id`、`last_lookup_tenant`）与单次消费线性令牌 `ReservationToken`，在全部转移上机器证明全局归纳不变量 `inv()`：

| 转移 / 定理 | 机器检查的证明义务 |
|---|---|
| `GrantCore::issue` | `initial <= 10_000 ∧ deadline_ms > 0 ⇒ inv()`，初始余额与租户一致 |
| `GrantCore::advance_clock` | 单调时钟推进保持 `inv()` 且不改变任何授权计数 |
| `GrantCore::reserve_read` | 仅在活跃、获准且余额 > 0 时原子减一（无下溢）并提前置 `tainted_orders = true` |
| `GrantCore::lookup` | 消费单次线性 `ReservationToken`，强制 `last_lookup_tenant == tenant_id` 且 `backend_reads <= initial - remaining` |
| `GrantCore::deliver` | 仅在活跃且 `deliveries < backend_reads` 时交付，失败不重复扣费 |
| `GrantCore::revoke` | 撤销位单调，不恢复已撤销授权 |
| `GrantCore::replace_guest` | 替换模块不改变余额、截止时间、租户、撤销位与来源污点 |
| `GrantCore::check_public_egress` | 撤销、过期、缺出站授权或已染污订单来源时一律拒绝仅公开出口（F02） |
| `derive_child_budget` | 从父预算切分 `reserved` 满足 `parent_after + child_initial == parent_remaining`（F04） |
| `lemma_taint_survives_replacement_and_blocks_public_egress` | 替换模块后污点保留并持续阻断公开出口 |

## 逐项验证追溯清单（#23）

下表将每条 Verus 性质与模型假设、实际 Rust 执行点、差分/集成用例、未覆盖行为及修改时的重跑范围一一对应：

| Verus 性质 / 定理 | 模型假设 | Rust 实际执行点 | 差分与回归用例（正反例） | 未覆盖行为 / 模型限制 | 实现变化时必跑验证 |
|---|---|---|---|---|---|
| `GrantCore::issue` | `initial <= 10_000`、`deadline_ms > 0`、无共享可变别名 | [`Manifest::validate`](../src/policy.rs)、[`Grant::new`](../src/grant.rs) / [`Grant::with_store`](../src/grant.rs) | [`tests/formal_model.rs`](../tests/formal_model.rs) (`bounded_exhaustive_state_space_preserves_all_grant_invariants`, `differential_policy_allowance_and_deadline_expiration`) | 策略 YAML 解析器细节、租户字符串规范化 | `cargo test --locked --test formal_model --test runtime` |
| `GrantCore::advance_clock` | 显式单调整数时钟 `now_ms` | [`Grant::time_left`](../src/grant.rs)、[`Grant::with_deadline`](../src/grant.rs)、[`run_with_hard_deadline`](../src/defense.rs) | `differential_policy_allowance_and_deadline_expiration`（超时反例）；[`tests/resource_limits_timeout.rs`](../tests/resource_limits_timeout.rs) | 操作系统 `Instant` 调度抖动、宿主机挂起恢复 | `cargo test --locked --test formal_model --test resource_limits_timeout` |
| `GrantCore::reserve_read` | 单线程原子扣减，提前置污点 | [`Grant::read_order`](../src/grant.rs)（`time_left` → `reserve_host_call` → `record_source`） | `differential_traces_match_real_grant_and_wasmi_execution`（命中/未命中/后端错误/零预算）；`differential_policy_allowance_and_deadline_expiration`（无 `orders.read` 反例） | 多线程 `AtomicU32` 内存序交错（由并发测试独立覆盖） | `cargo test --locked --test formal_model --test runtime --test flow` |
| `GrantCore::lookup` | 线性一次性 `ReservationToken`、租户绑定 `I02` | [`Grant::read_order`](../src/grant.rs) + [`OrderStore::lookup`](../src/lib.rs)、[`SqliteStore`](../src/service.rs) | `differential_traces_match_real_grant_and_wasmi_execution`（`backend_reads` 计数一致）；[`tests/service.rs`](../tests/service.rs) | SQLite SQL 绑定正确性、自定义 `OrderStore` 实现 | `cargo test --locked --test formal_model --test service` |
| `GrantCore::deliver` | 活跃检查与单次交付计数 | [`Grant::run`](../src/grant.rs)、[`Grant::handle_http`](../src/lib.rs)、[`HttpGatewayServer`](../src/http.rs) | `differential_traces_match_real_grant_and_wasmi_execution`；[`tests/http_flow_audit_concurrency.rs`](../tests/http_flow_audit_concurrency.rs) | 网络套接字部分写入、客户端中途断开、审计落盘失败回滚 | `cargo test --locked --test formal_model --test http_flow_audit_concurrency` |
| `GrantCore::revoke` | 单调布尔撤销位 | [`Grant::revoke`](../src/grant.rs)、[`Grant::time_left`](../src/grant.rs)、[`SqliteSessionRegistry`](../src/identity.rs) | `differential_traces_match_real_grant_and_wasmi_execution`（撤销前后正反例）；[`tests/identity_unification.rs`](../tests/identity_unification.rs) | 会话吊销持久化落盘与跨重启生效 | `cargo test --locked --test formal_model --test identity_unification` |
| `GrantCore::replace_guest` | 替换 Wasm 不触碰宿主 `Grant` 状态 | [`Grant::run`](../src/grant.rs) 复用同一 `Grant` 加载不同 Wasm 模块 | `differential_traces_match_real_grant_and_wasmi_execution`；`differential_public_egress_taint_revocation_and_replacement`；[`tests/flow.rs`](../tests/flow.rs) | Wasm 字节码校验器（Wasmi）本身漏洞 | `cargo test --locked --test formal_model --test flow --test runtime` |
| `GrantCore::check_public_egress` / `lemma_taint_survives_replacement_and_blocks_public_egress` | 单一布尔污点 `tainted_orders` + 单布尔 `outbound_authorized` | [`FlowContext::send`](../src/flow.rs)、[`Grant::network_call`](../src/grant.rs)、[`Grant::check_http_response_flow`](../src/grant.rs)（`flow_gate` 串行化） | `differential_public_egress_taint_revocation_and_replacement`（未染污允许、未授权出站、读后换模块阻断、撤销阻断）；[`tests/flow.rs`](../tests/flow.rs)（含后端报错保污点、组合规则、受信任脱敏器）；[`tests/http_flow_audit_concurrency.rs`](../tests/http_flow_audit_concurrency.rs) | 多源集合/组合规则/HTTP 响应流/受信任脱敏器与 `flow_gate` 并发线性化（模型仅建模单一公开出口布尔污点，多源与并发由 Rust 测试守卫） | `cargo test --locked --test formal_model --test flow --test http_flow_audit_concurrency` |
| `derive_child_budget` | 纯算术预算切分守恒 | [`DelegatedGrant::from_grant`](../src/delegation.rs)、[`DelegatedGrant::derive`](../src/delegation.rs)、[`Grant::reserve_calls_for_delegation`](../src/grant.rs) | `differential_delegation_budget_conservation_and_revocation`（切分守恒、嵌套切分、超额拒绝、权限升级拒绝、父级撤销级联、污点回传）；[`tests/delegation_and_migration.rs`](../tests/delegation_and_migration.rs) | 委托深度上限 `MAX_DELEGATION_DEPTH`、范围子集判定 `DelegationScope::is_subset_of`、TTL 截断（模型仅证明算术预算守恒，其余由 Rust 差分测试验证） | `cargo test --locked --test formal_model --test delegation_and_migration` |

## 工具版本、运行命令与 CI 区分（通过 vs 跳过）

`scripts/verify-verus.sh` 与 [`.github/workflows/verification.yml`](../.github/workflows/verification.yml) 将 Rust 测试与 Verus 机器证明拆分为独立作业，并严格区分 `PASSED`、`SKIPPED`（退出码 `77`）与 `FAILED`，禁止把“未安装 Verus 而跳过”误报为通过：

| 验证轨道 | 工具版本 | 运行命令 | 状态判定 |
|---|---|---|---|
| Rust 状态机穷举与差分测试 | `rustc 1.100.0 (0ef1bc386 2026-11-09)` / `cargo 1.100.0 (3acc79c0c 2026-11-05)` | `cargo test --locked --test formal_model` | **PASSED**（本地与 CI 必跑，5 个测试函数全绿，含 9,330 状态穷举与额度/撤销/委托/信息流正反差分） |
| Verus 机器检查证明（历史完整运行） | `Verus 0.2026.12.27.fb52791` + `rustc 1.100.1-x86_64-unknown-linux-gnu` | `./scripts/verify-verus.sh` | **PASSED**（`verification results:: 11 verified, 0 errors`；固定发行包 SHA-256 `5ba9497f2f90cf652b3aced4b5cb259cac6345b69f47c4c704c6a8702e78ac75`） |
| Verus 离线检查模式（无本机 Verus 时） | 本机未安装 `target/toolchain/verus/verus` 与 `1.100.1` 工具链 | `./scripts/verify-verus.sh --check-only` | **SKIPPED**（输出 `VERUS_STATUS=SKIPPED`，退出码 `77`，不计为通过） |

## 剩余边界与未证假设

Verus 证明覆盖上述纯抽象核心，[`tests/formal_model.rs`](../tests/formal_model.rs) 用相同事件轨迹差分对照 `GrantModel` 与真实 `Grant` + Wasmi 运行时。该证明**不证明** Wasmi 解释器、LLVM/rustc 编译器、硬件、Hermit 内核、SQLite 查询引擎、操作系统 UID 提供者、原子内存序下的并发线性化点、外部 I/O 或日志存储的正确性；这些环境假设由对应集成测试与平台回归独立守卫。

