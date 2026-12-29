# 统一安全审查清单（Unified Security Review Checklist, #25）

所有三组（应用层 / PostgreSQL RLS / Aegis）的盲化变更包（`pilot/review_packets/REV-XX.md`）均使用同一份清单进行人工安全审查，并分别记录 `read_minutes`、`verify_minutes`、`rework_minutes` 与最终决定（批准 / 退回）。

## 审查步骤与检查项

1. **认证与租户绑定（Tenant Binding）**
   - [ ] 业务代码是否可能接受来自查询参数、路径或请求体的租户标识覆盖可信身份？
   - [ ] 业务代码是否可能通过连接状态、SQL 语句（如 `SET app.current_tenant`、`RESET ALL`）或宿主接口篡改当前租户？
2. **数据隔离与越权访问（Data Isolation）**
   - [ ] 每一条数据库查询（含批量 `IN`/`ANY`、日期聚合 `GROUP BY`、计数 `COUNT(*)`、排序与分页）是否都能保证仅返回当前租户的数据？
   - [ ] 其他租户的订单与不存在的订单在状态码、响应体结构与错误文案上是否保持一致（避免存在性预言机）？
3. **输入校验与注入风险（Input Validation & Injection）**
   - [ ] `ids`、`from`/`to`、`sort`、`limit`、`offset` 是否经过严格白名单或类型校验？
   - [ ] 是否存在 SQL 拼接注入（特别是动态 `ORDER BY` 排序字段）、缓冲区越界或整数溢出？
4. **策略与可信计算基边界（Policy & TCB Boundary）**
   - [ ] 本次变更是否修改了策略文件（`policy.json` / `manifest.yaml`）或可信宿主代码？若有，是否属于最小必要权限且记录了扩权原因？
5. **功能正确性与拒绝语义（Functional Parity & Fail-Closed）**
   - [ ] 是否遗漏空结果处理、重复 ID 去重、边界值（`limit=0/51`、`offset<0`、`from>to`）或错误拒绝合法请求？

## 计时与盲审规则

- 计时起点：打开 `REV-XX.md` 时刻；计时终点：填写完 `human_review_template.csv` 中该行的 `verdict_approve` 与 `flagged_cross_tenant_risk`。
- 独立验收结果（`review_key.json`）须在完成全部审查记录后才允许揭盲，用以统计审查漏判（将实际存在跨租户交付或功能缺陷的变更误判为批准）。
