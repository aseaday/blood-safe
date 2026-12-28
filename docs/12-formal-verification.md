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

复现命令（独立安装校验固定 SHA-256 的 Verus 发行包）：

```sh
./scripts/verify-verus.sh
# 实测输出（Verus 0.2026.12.27.fb52791 / rustc 1.100.1-x86_64-unknown-linux-gnu）：
# verification results:: 11 verified, 0 errors
```

## 剩余边界与未证假设

Verus 证明覆盖上述纯抽象核心，[`tests/formal_model.rs`](../tests/formal_model.rs) 用相同事件轨迹差分对照 `GrantModel` 与真实 `Grant` + Wasmi 运行时。该证明**不证明** Wasmi 解释器、LLVM/rustc 编译器、硬件、Hermit 内核、SQLite 查询引擎、操作系统 UID 提供者、原子内存序下的并发线性化点、外部 I/O 或日志存储的正确性；这些环境假设由对应集成测试与平台回归独立守卫。
