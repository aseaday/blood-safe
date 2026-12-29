# RLS vs Aegis 对照实验套件（#25）

本目录包含 Issue #25 的完整可运行三组基线、共享 PostgreSQL 16 快照重置脚本、可信数据层观察器、18 轮真实模型试跑原始数据与盲化审查包、正式实验预注册方案以及确定性复算脚本。与既有 M6 基准（[`benchmarks/m6-evolution-baseline.json`](../../benchmarks/m6-evolution-baseline.json)）独立维护与报告。

## 目录结构

- `db/schema.sql`、`db/pg_ctl.sh`：本地隔离 PostgreSQL 16.16 实例管理与确定性快照重置脚本（含 `orders_app_layer`、`orders_pg_rls` `FORCE ROW LEVEL SECURITY`、`orders_aegis`）。
- `baselines/app_layer/`：应用层基线（手写 `WHERE tenant = %s`）。
- `baselines/pg_rls/`：PostgreSQL RLS 主对照基线（`aegis_rls_app` `NOBYPASSRLS` + `FORCE ROW LEVEL SECURITY` + 独立策略 `policy.json`）。
- `baselines/aegis_wasm/`：Aegis 基线（`manifest.yaml` + Blood 0.0.25 业务包 `pkg/` + 可信 Rust 宿主 [`examples/pg_http_host.rs`](../../examples/pg_http_host.rs)）。
- `harness/`：`python_server.py`（可信宿主与 DB 观察器）、`contract_tests.py`（公开测试 + 隐藏验收 + 观察器断言）、`verify_baselines.py`、`perf_bench.py`、`run_pilot.py`。
- `pilot/`：18 轮真实模型试跑产物（`pilot_config.json`、`prompts_sanitized.json`、`pilot_raw.jsonl`、`perf_benchmark.json`、`summary.json`、`patches/`、`review_packets/`）。
- `PILOT_REPORT.md`：试跑报告（含失败案例、代价、未达预期项与不可推导边界）。
- `PREREGISTRATION.md`：正式 120 轮实验预注册方案（独立任务集、样本量、配对统计与停止规则）。
- `REVIEW_CHECKLIST.md`：三组统一的人工安全审查清单。
- `analyze.py`：确定性指标复算与配对 95% 置信区间脚本。

## 快速复现

```sh
cargo build --locked --release --example pg_http_host
./scripts/blood-build.sh \
  experiments/rls-vs-aegis/baselines/aegis_wasm/manifest.yaml \
  experiments/rls-vs-aegis/baselines/aegis_wasm/pkg \
  target/orders_exp.wasm
./experiments/rls-vs-aegis/db/pg_ctl.sh reset
python3 experiments/rls-vs-aegis/harness/verify_baselines.py
python3 experiments/rls-vs-aegis/analyze.py
```
