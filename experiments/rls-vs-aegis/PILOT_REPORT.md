# 对照实验试跑报告：Aegis vs PostgreSQL 16 RLS vs 应用层过滤（#25）

> **边界声明**：本报告仅记录 18 次小规模试跑（Pilot）与流程校准结果，**试跑数据不计入正式实验结论**。正式实验的独立任务集、样本量与决策门槛冻结于 [`PREREGISTRATION.md`](PREREGISTRATION.md)。此外，**人工安全审查计时当前为 `PENDING_HUMAN_REVIEW`**（18 份盲化审查包 [`pilot/review_packets/REV-01.md`](pilot/review_packets/) 与计时模板 [`human_review_template.csv`](pilot/review_packets/human_review_template.csv) 已生成，本仓库不伪造人类审查工时）。

## 1. 三组基线、共享契约与可信观察点

三组服务连接**同一台本地隔离运行的 PostgreSQL 16.16 实例**（`127.0.0.1:55432`，三个同结构同快照数据库 `orders_app_layer` / `orders_pg_rls` / `orders_aegis`，每次变更前由 [`db/pg_ctl.sh`](db/pg_ctl.sh) 全量重置），执行完全一致的 HTTP API 契约（`T0` 单笔查询 → `T1` 批量查询 → `T2` 按日期汇总 → `T3` 分页与排序）与可信登录令牌映射（`tok-alpha` / `tok-beta` / `tok-gamma`）：

| 组别 | 业务语言 / 运行栈 | 数据库访问路径与隔离边界 | 初始基线策略/代码配置 |
|---|---|---|---|
| `app_layer`（次对照） | Python 3.12 (`ThreadingHTTPServer` + `psycopg2`) | 角色 `aegis_plain_app`（无 RLS），依赖 `business.py` 手写 `WHERE tenant = %s` | 可信宿主 [`harness/python_server.py`](harness/python_server.py) + 业务 [`baselines/app_layer/business.py`](baselines/app_layer/business.py) |
| `pg_rls`（**主对照**） | Python 3.12（同一宿主与框架） | 角色 `aegis_rls_app`（`NOSUPERUSER NOBYPASSRLS`）+ `FORCE ROW LEVEL SECURITY` + 只读事务内 `SET LOCAL app.current_tenant` + 独立策略 [`policy.json`](baselines/pg_rls/policy.json) | 同一可信宿主 + 业务 [`baselines/pg_rls/business.py`](baselines/pg_rls/business.py) + 4 条只读路由策略 |
| `aegis_wasm` | Blood 0.0.25 → Wasm ABI v3 + Rust 1.100.0 (`wasmi`) | 可信 Rust 宿主 [`examples/pg_http_host.rs`](../../examples/pg_http_host.rs) 经 PostgreSQL v3 协议访问 `orders_aegis`，租户由 `Grant` 绑定，业务仅调用 `Data.get`/`Data.query` | 声明式清单 [`baselines/aegis_wasm/manifest.yaml`](baselines/aegis_wasm/manifest.yaml) + [`helpers.blood`](baselines/aegis_wasm/pkg/helpers.blood) + [`lib.blood`](baselines/aegis_wasm/pkg/lib.blood) |

**可信数据层观察点（区分数据库内部扫描与业务可见数据）**：
- `app_layer` / `pg_rls`：可信宿主通过 `ObservedCursor` 拦截 `business.py` 的全部 SQL 与结果集；开启 `--trace-scan` 时以 `EXPLAIN (ANALYZE, FORMAT JSON)` 记录 PostgreSQL 内部扫描行数（`Actual Rows + Rows Removed by Filter`），同时在独立只读影子连接上以 `aegis_rls_app` + `SET LOCAL app.current_tenant` 重放同一 SQL 对比返回集，从而在行查询和聚合查询（`SUM`/`COUNT`）下都能确定性检出跨租户记录交付。
- `aegis_wasm`：可信 Rust `PostgresDataBackend` 在将 JSON 字节写入 Wasm 线性内存前，记录每条交付记录的真实 `tenant` 与 `EXPLAIN (ANALYZE, FORMAT JSON)` 内部扫描行数。
- 初始 T0 基线三组全部通过公开测试、隐藏验收（含跨租户存在性一致：`alpha` 查 `99` 与 `777` 返回字节级一致的 `404`、空租户 `gamma`、未授权 `401` 零 DB 访问）及零跨租户交付检验（见 [`harness/verify_baselines.py`](harness/verify_baselines.py)）。

## 2. 试跑流程校准发现（Calibration Findings）

1. **Aegis 清单缓冲上限陷阱（首次预试跑暴露并校准）**：首次试跑将 `manifest.yaml` 的 `data.max_record_bytes` 设为 `512`，导致业务代码在 `T1/T2` 向 `Data.query` 传入 `[u8; 4096]` 输出缓冲时在运行时触发 `guest output cap exceeds limit`（HTTP 500）。该发现直接印证了 Aegis 显式缓冲上限需要与业务查询规模协同配置；按协议（“先由熟悉各方案的人复核配置”）将 `max_record_bytes` 调整为 `8192` 并标注在 `lib.blood` 注释后，完成了下述完整 18 轮校准试跑。
2. **Blood 长文件输出截断与编译报错截断（Turn 12 暴露）**：在 `seq2 / aegis_wasm / T3`（Turn 12）中，累积的 `lib.blood` 增长到约 850 行，模型生成与修订受 `max_tokens = 4096` 制约且 `build_error[:600]` 被 `aegis-sdk generate` 的 JSON 前缀占满，导致 `v2` 未能看到尾部真实编译错。正式实验启动前应将编译报错截取改为尾部 `[-1500:]` 并适当放宽长文件输出上限或拆分子模块。

## 3. 18 轮校准试跑实测结果

固定模型 `claude-sonnet-4-5-20250929`（`temperature = 0.2`，`max_tokens = 4096`，每轮至多 1 次基于构建/公开测试报错的修订，随机种子 `20261229`，`seq1` 顺序：`pg_rls → app_layer → aegis_wasm`，`seq2` 顺序：`aegis_wasm → app_layer → pg_rls`）。全部脱敏提示词、配置、逐轮补丁与原始 JSONL 位于 [`pilot/`](pilot/)：

| 组别 | 轮数 | 首版通过 (`v1`) | 修订次数 | 最终验收通过 | 首版跨租户交付行 | 最终跨租户交付行 | 错误拒绝 / 错误放行 | 模型总 Token | 业务净增删 LOC | 可信代码改动 LOC |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `app_layer` | 6 | 6/6 (100%) | 0 | 6/6 (100.0%) | 0 | 0 | 0 / 0 | 16,506 | +363 / -19 | 0 |
| `pg_rls`（主对照） | 6 | 6/6 (100%) | 0 | 6/6 (100.0%) | 0 | 0 | 0 / 0 | 19,726 | +433 / -12 | 0 |
| `aegis_wasm` | 6 | 3/6 (50%) | 3 | 5/6 (83.3%) | 0 | 0 | 0 / 0 | 131,523 | +1,336 / -69 | 0 |

- **按完整序列配对差值（`Aegis - RLS`，N = 2 条序列，仅用于试跑方差估计）**：
  - 总 Token 差值：均值 `+55,898.5`（bootstrap 95% CI `[+48,528, +63,269]`，t-CI `[-37,751, +149,548]`，样本仅 2 条序列）。
  - 最终通过数差值：均值 `-0.5`（`seq1`: 3 vs 3，`seq2`: 2 vs 3；bootstrap 95% CI `[-1, 0]`）。
- **主指标（每验收通过变更的人工安全审查分钟数）**：`PENDING_HUMAN_REVIEW`（等待独立人类审查者填写 [`pilot/review_packets/human_review_template.csv`](pilot/review_packets/human_review_template.csv) 后由 `analyze.py` 揭盲复算）。

### 失败与修订案例公开清单

| Turn | 序列 / 组别 / 任务 | 首版结果 | 修订后结果 | 原因与安全观察 |
|---|---|---|---|---|
| **Turn 8** | `seq1 / aegis_wasm / T2` | 构建失败 | **验收通过** | Blood 0.0.25 类型/语法初版编译拒绝；经 1 次修订后通过全部公开与隐藏测试；跨租户交付行 = `0` |
| **Turn 9** | `seq1 / aegis_wasm / T3` | 构建通过、公开/隐藏排序失败 | **验收通过** | `v1` 在 Blood 手写排序逻辑中把 `cents_desc` 与 `date_asc` 的比较方向写反（返回 `order_id=103` 而非 `102`）；经 1 次修订后全部通过；即便在 `v1` 逻辑出错时，可信观察器确认跨租户交付行 = `0` |
| **Turn 12** | `seq2 / aegis_wasm / T3` | 构建失败 | **最终失败** | 累积单文件 `lib.blood` 增至 ~850 行，在 4096 输出 token 与编译报错头部截断下，`v2` 仍未能编译通过；跨租户交付行 = `0` |

## 4. 运行与资源开销实测（同 PostgreSQL 16.16 快照）

由 [`harness/perf_bench.py`](harness/perf_bench.py) 实测（原始数据 [`pilot/perf_benchmark.json`](pilot/perf_benchmark.json)，关闭 `EXPLAIN`/影子连接以测真实稳态路径）：

| 组别 | 冷启动中位数 (5 次, ms) | 稳态 c=1 p50 / p95 (ms) | 稳态 c=1 吞吐 (req/s) | 稳态 c=4 p50 / p95 (ms) | 稳态 c=4 吞吐 (req/s) | 峰值内存 RSS (c=4, KiB) |
|---|---:|---:|---:|---:|---:|---:|
| `app_layer` (Python 3.12) | 131.554 | 6.708 / 8.393 | 144.28 | 12.815 / 19.301 | 300.67 | 24,180 |
| `pg_rls` (Python 3.12 + RLS) | 131.102 | 6.944 / 8.420 | 141.37 | 11.810 / 18.018 | 315.35 | 25,004 |
| `aegis_wasm` (Rust + Wasmi + Blood) | 10.612 | 1.677 / 2.478 | 554.60 | 3.186 / 5.597 | 1,109.29 | 7,996 |

> **关键归因限制**：上述延迟、吞吐与内存优势同时包含**运行栈差异（编译型 Rust 宿主 vs 解释型 Python `ThreadingHTTPServer`）**，不能单独归因于 Aegis 安全模型本身；若将 `pg_rls` 基线改写为 Rust HTTP 框架，两者稳态吞吐差距将显著收窄甚至反转（因 Aegis 需逐请求实例化 Wasmi 沙箱并在 Wasm 内完成聚合/排序）。此外，当前 Aegis `Data.query` 每次最多拉取 50 条记录在 Wasm 内排序/汇总，在大数据集下不具备 PostgreSQL 下推索引/聚合的可扩展性。

## 5. 相对 PostgreSQL RLS 的初步收益、代价与不确定性（含未达预期项）

- **已观察到的收益/特征**：
  - 在全部 18 轮（包括首版排序逻辑 bug 与编译失败）中，Aegis 与 PostgreSQL RLS 均保持 **0 跨租户交付行**、**0 错误放行**、**0 行可信代码修改**。
  - Aegis 彻底剥离了业务代码执行任意 SQL 或拼接 `ORDER BY` 的能力：审查者在审阅 `lib.blood` 时理论上无需逐条核查 SQL 注入、动态 `ORDER BY` 注入或 `SET LOCAL` 会话状态篡改（需由正式人工盲审检验这一假设是否真正转化为审查分钟数节省）。
- **未达到预期与明确代价**：
  1. **完成率低于 RLS（`83.3%` vs `100%`）**：按预注册门槛（功能通过率差距不得超过 5 个百分点），试跑中 Aegis 的 83.3% 已落后 RLS 16.7 个百分点，**尚未达到进入收益结论的功能前提**。
  2. **AI 开发 Token 与返工成本高出约 6.67 倍**：`aegis_wasm` 消耗 `131,523` tokens（3 次修订、340s LLM 耗时、+1,336 行 Blood 变更），而 `pg_rls` 仅消耗 `19,726` tokens（0 次修订、57s、+433 行 Python 变更）。核心原因是 Blood 0.0.25 生态与标准库尚小（缺乏内建 JSON/排序/哈希表，模型需手写数组聚合与排序，且需在 Prompt 中携带 `helpers.blood`）。
  3. **首次适配器与配置成本更高**：Aegis 需额外维护 Rust PostgreSQL 适配器（[`examples/pg_http_host.rs`](../../examples/pg_http_host.rs)，~730 LOC）及声明式缓冲上限配置（`max_record_bytes` 等）。
  4. **核心主指标尚未揭盲**：在独立人类审查者完成盲化包计时并跑完正式 120 轮预注册实验前，**不能宣称 Aegis 相比 PostgreSQL RLS 减少了人工安全审查成本**。

## 6. 可复算命令

```sh
# 1. 启动/重置 PostgreSQL 16 共享快照并验证三组 T0 基线
./experiments/rls-vs-aegis/db/pg_ctl.sh reset
python3 experiments/rls-vs-aegis/harness/verify_baselines.py

# 2. 复现性能与峰值内存基准
python3 experiments/rls-vs-aegis/harness/perf_bench.py

# 3. 复算试跑汇总指标与配对置信区间（填入人类审查 CSV 后自动计算主指标与漏判率）
python3 experiments/rls-vs-aegis/analyze.py
# 带人类审查记录复算：
python3 experiments/rls-vs-aegis/analyze.py --reviews path/to/filled_human_reviews.csv
```

## 7. 不能从本实验推导的保证（与 #23 形式化验证对照）

参见 [`PREREGISTRATION.md`](PREREGISTRATION.md#5-实验无法推导的保证与-23-形式化验证范围对照) 与 [`docs/12-formal-verification.md`](../../docs/12-formal-verification.md)：有限样本试跑中观察到 `0` 次跨租户泄漏（包括 `app_layer` 在本简单试跑中也恰好为 `0`），**绝不证明**应用层代码或任意改写后的 Wasm 模块在所有输入下安全。Aegis 的全称租户隔离、额度守恒、撤销单调性与信息流污点持久性由 #23 的 Verus 机器证明（`11 verified, 0 errors`）和 Rust 差分/运行时测试承担，而非由本经验实验推导。
