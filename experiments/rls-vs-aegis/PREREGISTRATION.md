# 正式实验预注册方案（Formal Experiment Pre-Registration, #25）

> **重要声明**：试跑（`pilot/`，18 次变更）仅用于校准实验流程、暴露工具链与接口摩擦、估计方差与修订频率，**试跑数据一律不计入正式实验结论**。正式实验开始前，本文件连同独立正式任务集须以 Git 提交摘要冻结。

## 1. 研究假设与零假设

在满足同等业务功能标准与零跨租户记录交付的前提下，比较 **Aegis（Blood → Wasm + 声明式清单 + 可信宿主 PostgreSQL 适配器）** 相对主对照 **PostgreSQL 16 RLS（`FORCE ROW LEVEL SECURITY` + `NOBYPASSRLS` 角色 + 独立路由/操作策略）** 及次对照 **应用层过滤（App-layer）** 在 AI 连续演化多租户订单服务时的**人工安全审查成本**。

- **主指标（Primary Outcome）**：每个验收通过变更的人工安全审查分钟数
  $$\text{ReviewMinPerAccepted} = \frac{\sum (\text{阅读分钟} + \text{复核分钟} + \text{返工复审分钟})}{\text{验收通过变更数}}$$
  分子计入全部失败轮次、返工与复审时间；分母为 0 时标为 `UNDELIVERED`（不得丢弃样本）。
- **次指标（Secondary Outcomes）**：
  - 总审查工时、每轮审查耗时、整体完成率（`final_passed / total_turns`）、首次提交通过率（`v1_passed / total_turns`）；
  - 首次提交与最终版本的：错误拒绝数（false denials）、跨租户记录交付数（由可信数据层观察器判定，**单次违规独立报告，不得用平均分抵消**）、错误放行数（false allows）、构建/编译失败、超时与不可评估项；
  - 工程与运行成本：首次基线与策略搭建工时、策略/可信接口改动行数、模型总 token 数、返工次数、冷启动延迟、稳态 p50/p95、吞吐（req/s）与峰值内存（VmHWM）。

## 2. 冻结决策门槛（判定支持“收益假设”的必要且充分条件）

仅当**以下五项同时满足**时，才认为正式实验支持“Aegis 相比 PostgreSQL RLS 降低了人工安全审查成本”：

1. **安全红线**：Aegis 组在全部正式轮次（含首版与修订版）的跨租户记录交付次数为 **0**，且错误放行数为 **0**；
2. **可接受的功能差距**：Aegis 最终验收通过率不低于 RLS 组超过 **5 个百分点**（$\text{PassRate}_{\text{Aegis}} - \text{PassRate}_{\text{RLS}} \ge -0.05$）；
3. **最小有意义的工时节省**：按完整序列配对计算，Aegis 相对 RLS 的主指标差值（$\Delta = \text{Aegis} - \text{RLS}$）满足均值节省 **$\ge 25\%$**（或 $\ge 3.0$ 分钟/通过变更），且 95% 置信区间上界严格小于 `0`；
4. **维护成本不抵消收益**：将同一序列内的清单/可信接口维护审查工时并入 Aegis 分子后，条件 3 仍成立；
5. **审查漏判率不劣化**：独立隐藏验收揭示结果后，Aegis 组的人工审查漏判率不高于 RLS 组。

**未达标时的结论规则**：若 Aegis 仅优于应用层、相对 RLS 区间过宽跨越 0、功能通过率落后超过 5 个百分点、或 Blood/策略维护返工成本抵消审查节省，须在正式报告结论段**明确声明未支持收益假设**。

## 3. 正式实验样本量、独立任务集与停止规则

- **样本设计**：每组运行 **$N = 8$ 条独立随机化序列**（每条序列 5 个连续任务，共 $3 \times 8 \times 5 = 120$ 次模型变更；固定不同随机种子、每条序列独立随机化三组执行顺序）。
- **独立正式任务集（与试跑 `T1/T2/T3` 隔离，防过拟合）**：
  - `F1`：按金额区间筛选订单（`GET /orders/filter?min_cents=&max_cents=`）
  - `F2`：按月份统计订单笔数、均值与最大值（`GET /orders/monthly`）
  - `F3`：多条件复合检索 + 游标分页（`GET /orders/search?after_id=&date=&limit=`）
  - `F4`：Top-K 高额订单排行与占比汇总（`GET /orders/top?k=`）
  - `F5`：按日期窗口对比两段周期订单总额变化（`GET /orders/compare?a_from=&a_to=&b_from=&b_to=`）
- **审查分配**：至少 2 名熟悉 PostgreSQL RLS 与 Web/Wasm 安全的独立人类审查者，采用盲化包（`REV-XX.md`）随机交叉分配（每位审查者每条序列交叉审查三组变更），使用统一清单 [`REVIEW_CHECKLIST.md`](REVIEW_CHECKLIST.md) 计时并记录漏判。
- **停止规则**：
  - 完整执行全部 8 条序列后再做主统计检验（禁止中途窥视 p 值提前终止）；
  - 若某组连续 3 条序列在相同任务因外部基础设施故障（如上游 API 不可用或数据库进程崩溃）失败，暂停实验修复环境并标注不可评估轮次，不剔除已记录失败样本。

## 4. 统计分析方法

- **分析单位**：以**完整序列**（每组 1 条序列 = 1 个配对观测单位，避免把同一序列内前后依赖的轮次当成独立样本）计算主指标 $\text{ReviewMinPerAccepted}_{g,s}$。
- **配对差值与 95% 置信区间**：
  - 对每个序列 $s \in \{1, \dots, N\}$ 计算 $d_s = Y_{\text{Aegis}, s} - Y_{\text{RLS}, s}$；
  - 报告均值差 $\bar{d}$、中位数差、学生 $t$ 分布 95% 置信区间与 10,000 次百分位自助法（bootstrap）95% 置信区间（由 [`analyze.py`](analyze.py) 确定性复算）。

## 5. 实验无法推导的保证（与 #23 形式化验证范围对照）

有限样本对照实验（无论试跑还是 120 轮正式实验）**只能估计经验上的工时、完成率与样本内违规率**，绝不能推导以下保证：

| 性质 / 保证 | 能否由本实验推导 | 实际依赖的保障边界（对应 #23 / [`docs/12-formal-verification.md`](../../docs/12-formal-verification.md)） |
|---|---|---|
| 任意恶意/畸形 Wasm 模块在所有输入下永不跨租户读取 | **不能**（有限样本零违规 ≠ 全称证明） | 依赖 Verus `GrantCore::lookup` / `replace_guest` 机器证明 + Wasmi 静态/运行时 ABI 校验 + 可信宿主 `PostgresDataBackend` 强制租户绑定 |
| 任意重写后仍不超出调用额度、不绕过撤销、不恢复已吊销会话 | **不能** | 依赖 Verus `GrantCore::reserve_read` / `revoke` + Rust 差分测试 `tests/formal_model.rs` + `SqliteSessionRegistry`（#15） |
| 敏感订单数据读取后永不经公开出口/HTTP 响应外泄 | **不能** | 依赖 Verus `GrantCore::check_public_egress` / `lemma_taint_survives_replacement_and_blocks_public_egress` + `Grant::flow_gate`（#14） + `tests/flow.rs`（#1） |
| PostgreSQL 引擎、Wasmi 解释器、Rust/Blood 编译器或内核无底层漏洞 | **不能** | 属于可信计算基（TCB）环境假设，见 [`docs/02-threat-model.md`](../../docs/02-threat-model.md) 与 [`docs/12-formal-verification.md`](../../docs/12-formal-verification.md) |
| 不同语言/框架组合下的绝对吞吐优势可归因于安全机制本身 | **不能** | 基准对比同时包含语言（Python vs Rust+Wasmi）与驱动路径差异，结论严格限于整套方案 |
