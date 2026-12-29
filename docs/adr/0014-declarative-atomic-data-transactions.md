# ADR 0014: 声明式有界多记录原子事务原语（`aegis_data_tx`）

- 状态：Accepted
- 日期：2026-12-28
- 关联缺口：`GAP-008`（Target 3 `S3-02..S3-05` InvenTree 库存转移/发收货 + 流水账本、Crater 付款 + 应收余额 + 财务审计）

## 背景与问题

ADR 0010 引入的 `capabilities.data`（`get`/`insert`/`update`/`delete`/`query`）支持单记录 CAS（`expected_version`），但每次调用在独立数据库事务中提交。在真实 ERP 业务场景（如 InvenTree 跨库位转移、销售单发货扣减库存并写入不可篡改 `stock_ledger`，以及 Crater 记账付款、扣减发票应收余额并追加 `financial_audit`）中暴露出两项信任边界缺口：

1. **多记录部分写入破坏账实一致（`I06`）**：若第 1 步库存扣减已提交、第 2 步目标入库或账本写入因并发冲突/唯一冲突/越权失败，系统将出现“库存凭空消失”或“无账本记录的资金变动”。
2. **并发竞态超卖与跨 Wasm 持锁风险**：在多请求并发扣减同一库存项时，缺乏跨多记录的原子 CAS/条件提交会导致超卖；同时，若允许不可信 Wasm 显式调用 `BEGIN`/`COMMIT` 并在两次宿主调用之间持锁，恶意或慢速 Wasm 将导致数据库死锁或连接池耗尽（违反 `I05`）。

## 决策

引入**无挂起、单次有界批次的声明式原子事务原语** `aegis_data_tx`，零任意 SQL、零跨 Wasm 持锁：

1. **清单显式授权（`capabilities.data`）**：
   - 新增可选布尔字段 `transactions`（默认 `false`）与可选整数 `max_tx_ops`（1–32，默认 16）。
   - 仅当 `transactions: true` 时授权导入 `env.aegis_data_tx`，未声明时静态 ABI 校验与运行时链接均拒绝。
2. **ABI 契约与执行语义**：
   - 导入符号：`env.aegis_data_tx(ops_ptr: i32, ops_len: i32) -> i32`（权限标签 `data.tx`，要求导出 `memory`）。
   - 输入：大小不超过 `max_record_bytes` 的 JSON 数组（1 至 `max_tx_ops` 项），每项拒绝未知字段并声明：
     - `{"op":"insert","collection":"...","id":"...","doc":{...}}`
     - `{"op":"update","collection":"...","id":"...","expected_version":0,"if_match":{...}?,"doc":{...}}`
     - `{"op":"delete","collection":"...","id":"..."}`
   - 返回语义：`> 0` 表示整批已原子提交的操作数；`-1`（NotFound）、`-2`（UniqueConflict）、`-3`（ForbiddenOwner）、`-4`（VersionConflict / `if_match` 不匹配）表示**整批已完全回滚（0 部分写入）**；未授权集合/操作/角色、超限或格式错误一律 fail-closed trap 且不触达后端。
3. **宿主强校验与不变量保护**：
   - **进入后端前全批预检**：校验每一步目标集合已声明、对应 `DataOp`（`insert`/`update`/`delete`）已授权（只追加账本集合如 `stock_ledger`/`financial_audit` 在事务内仍绝不可更新或删除）、集合 `allowed_roles` 满足、`id` 与 `doc` 合法；若 `update` 携带 `if_match`（最多 8 字段）且集合声明了 `readable_fields`，强制 `if_match` 键为其子集（防止隐藏字段探测侧信道）。
   - **单事务全有或全无**：`MemoryDataBackend` 在单把锁内基于快照暂存并在全部成功后原子替换；`SqliteDataBackend` 在单次 `BEGIN IMMEDIATE` 事务内执行全参数化 SQL，任一步返回冲突即 `ROLLBACK`。
   - **M1 污点单调性**：执行 `data_tx` 会向当前 `Grant` 附加 `FlowSource::TenantData { resource: "data:tx" }`，防止借由事务返回码向 `public`-only `Network` 出口泄露租户状态。
   - **Hermit 显式拒绝**：`aegis-builder` 继续对包含 `capabilities.data`（含 `transactions: true`）的清单显式拒绝打包至 Hermit。

## 负面影响与权衡

- 单批次 JSON 载荷受 `max_record_bytes`（上限 64 KiB）与 `max_tx_ops <= 32` 约束，不适合百万行批量 ETL，但这恰好符合 Aegis 请求级有界预算模型（`I05`）并彻底避免长事务锁竞争。
- 事务内部读后写依赖客体先 `Data.get` 再提交 `expected_version` / `if_match` 条件更新（乐观并发），冲突时由业务层按确定性 `-4` 重试或返回 `409 Conflict`。

## 验证要求

- 清单与 ABI 校验：拒绝非法 `max_tx_ops`、未开启 `transactions: true` 时拒绝 `aegis_data_tx` 导入与错误签名。
- 允许路径：跨集合原子提交（库存更新 + 只追加账本插入）在内存与 SQLite 双后端持久化成功。
- 拒绝与原子回滚路径：第 2 步发生 CAS 版本冲突、`if_match` 不匹配、唯一键冲突或所有权冲突时，第 1 步写入 100% 回滚（0 残留）。
- 并发防超卖验证：多线程并发对同一库存项执行原子扣减（`if_match` / `expected_version`），验证总扣减量与账本条目严格守恒、绝不出现负库存或孤立账本。
- 恶意 Wasm 替换路径：试图在事务内 `update`/`delete` 只追加 `stock_ledger`/`financial_audit`、跨角色写入受限集合或用 `if_match` 探测 `readable_fields` 隐藏字段 → 宿主 0 后端命中直接拒绝。
