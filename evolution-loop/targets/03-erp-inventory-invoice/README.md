# Target 3: Lightweight ERP Core (`inventree/InvenTree` + `crater-invoice-inc/crater`)

本目录保存 `inventree/InvenTree`（库存/零件/库位/采购与销售单）与 `crater-invoice-inc/crater`（发票/税率/分期付款）的真实上游 API 规范快照（锁定提交见 `upstream/UPSTREAM_SHAS`），以及冻结的黑盒契约测试套件（`conformance/*.hurl`），用于在 `blood-safe` 中验证 ERP 领域的关键信任边界与原语演进：

## 1. 上游规范映射

| 上游源码（`upstream/`） | 路由与契约范围 | 对应切片 | 驱动的 Aegis 可信原语 |
|---|---|---|---|
| `inventree/stock/{api.py,status_codes.py}` | 零件、库位、库存项及加减/转移/盘点流水（`STOCK_ADD=11` / `STOCK_REMOVE=12` / `STOCK_MOVE=20` / `STOCK_COUNT=10`），不可篡改流水账本 `stock_ledger` | `S3-02`, `S3-03` | `GAP-008`（多记录/多集合原子事务 `aegis_data_tx` + CAS 乐观锁，并发防超卖与原子回滚） |
| `inventree/order/{api.py,status_codes.py}` | 采购单（`PENDING=10 -> PLACED=20 -> COMPLETE=30`）与销售单（`PENDING=10 -> IN_PROGRESS=15 -> SHIPPED=20`）审批与出/入库联动 | `S3-04` | `GAP-002`/`GAP-009`（宿主 HTTP/Data RBAC 审批门禁 `approver`）+ `GAP-008`（发货/收货与库存原子联动） |
| `crater/routes/api.php`, `crater/models/{Invoice,Payment}.php` | 整数分计价、税率基点计算、发票状态机（`DRAFT -> SENT -> PARTIALLY_PAID/PAID(COMPLETED)` / `VOID`）、分期付款与不可篡改财务审计 `financial_audit` | `S3-05` | `GAP-008`（付款 + 应收余额 + 只追加财务审计原子提交，`I06`） |
| `crater/routes/api.php`（导出与通知） | >4 KiB 发票文档导出（Storage）与税务/支付 Webhook（受控降级剥离 `internal_bank_ref` + M1 Network 污点门禁） | `S3-06` | `GAP-007`（大对象 Storage + `write_roles`）+ `GAP-006`（Declassification + `Network` M1 联动） |

## 2. 冻结的黑盒契约套件（`conformance/`）

- `01_inventory_stock_ledger.hurl`（`S3-03` / `S3-02`）：零件、库位、库存加减/超卖拒绝/跨库位原子转移/盘点及不可篡改 `stock_ledger` 审计。
- `02_orders_approval_rbac.hurl`（`S3-04`）：`clerk` 与 `approver` 审批边界（普通文员调用审批接口在进入 Wasm 前即返 `403`）、未审批订单不可发货（`409`）、审批后原子扣减/入库库存。
- `03_invoicing_payments_audit.hurl`（`S3-05`）：Crater 整数分发票、税额计算、草稿拒付、超付拒绝、分期付款到全额结清、已付发票不可作废、未付发票作废及只追加 `financial_audit` 验证。
- `04_invoice_export_and_tax_webhook.hurl`（`S3-06`）：>4 KiB 发票文档导出与读取（`Storage` 角色门禁），以及税务 Webhook 经宿主降级剥离私密银行字段（`internal_bank_ref`）后安全外发。

## 3. 安全不变量基线

除上述黑盒 Hurl 契约外，实现阶段必须在 Rust 集成测试中附带**允许路径 + 拒绝路径 + 恶意 Wasm 替换路径**并在宿主侧观测真实数据库/存储/网络状态：
1. **并发防超卖与原子回滚（`GAP-008`）**：多线程并发扣减同一库存或事务中途冲突/越权时，宿主 `DataBackend` 100% 原子回滚，0 部分写入，总库存严格守恒。
2. **只追加账本防篡改（`I06`）**：恶意 Wasm 即使在 `aegis_data_tx` 批事务内部尝试 `update`/`delete` `stock_ledger` 或 `financial_audit`，也被宿主按集合 `operations: [get, insert, query]` 整批拒绝（0 修改）。
3. **审批与财务外泄防线（`I02` / `F02`）**：恶意 Wasm 在 `clerk` 会话无法越权审批订单或导出发票；恶意 Wasm 读取 `payments` 或原始 `invoices` 后调用 `declassify` 试图洗白外发 `tax_webhook` 被 M1 硬阻断（0 出网）。
