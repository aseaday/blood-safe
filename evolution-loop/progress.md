# 自主迭代进度日志

## Iteration 0 — 初始化闭环与 0 号靶标锁定（2026-12-28）

- **目标**：建立基于 GitHub 开源 CMS/ERP 的自主迭代状态机、门禁脚本、安全护栏与首批原语缺口清单。
- **分支**：`iter/oss-driven-primitives`
- **已锁定靶标**：
  1. `01-realworld-cms`：`realworld-apps/realworld`（Conduit CMS API，已抓取官方 `openapi.yml` 与全部 13 个 `.hurl` 测试套件至 `evolution-loop/targets/01-realworld-cms/upstream/`）
  2. `02-ghost-cms-core`：`TryGhost/Ghost`（核心发布/字段 RBAC/信息流降级/大对象媒体/Webhook）
  3. `03-erp-inventory-invoice`：`inventree/InvenTree` + `crater-invoice-inc/crater`（库存原子事务/采销审批/开票收款）
- **受影响的信任边界/不变量**：本轮未改动可信底座源码，仅建立外部契约快照与自动化验证骨架。
- **首批识别原语缺口**：`GAP-001` ~ `GAP-008`（详见 `evolution-loop/gap-log.md`）。
- **下一轮（Iteration 1）最小任务**：攻克 `S1-01` / `GAP-001` — 设计并落地 **ABI v3 结构化请求/响应入口**（先写 ADR + 契约/安全测试，再更新 `policy.rs`/`abi.rs`/`runtime.rs`/`aegis-sdk.rs`/原生 IPC/Hermit 显式处理，并用 Blood 跑通首个结构化 HTTP 网关切片 `GET /api/tags`）。
