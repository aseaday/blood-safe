# 14 实验与数据解释

## 已有证据

| 实验 | 输入、执行器 | 可复核记录 |
|---|---|---|
| 原生权限与审计 | Rust、WAT、Unix 套接字、SQLite | [测试目录](../tests)、[服务演示](../scripts/service-smoke.sh) |
| 模块替换 | 固定策略、100 个生成变体、两个租户 | [演化协议](13-ai-evolution.md) |
| SDK 接入前的 ARM64 对照（macOS arm64） | 六种 Hermit 镜像，每种 11 轮 | [原始 JSON](../benchmarks/hermit-arm64.json) |
| SDK v1 的 ARM64 对照（macOS arm64） | 同类矩阵，含共享 ABI 预检 | [原始 JSON](../benchmarks/hermit-sdk-v1.json) |
| ABI v2 与多原语对照（Linux x86_64, QEMU 8.2.2 TCG） | 六种原矩阵 + Blood 多文件 `commerce` 镜像，每种 11 轮 | [原始 JSON](../benchmarks/hermit-abi-v2-linux-x86_64.json) |
| M6 四组基线快照（Linux x86_64） | A/B/C 原生对比 + D Hermit `commerce` 指标 | [原始 JSON](../benchmarks/m6-evolution-baseline.json) |
| #25 三组对照试跑（App-layer / PostgreSQL 16 RLS / Aegis Blood+Wasm，独立于 M6） | 共享 PostgreSQL 16.16、`claude-sonnet-4-5-20250929` 18 轮试跑 + 冷启动/吞吐/RSS + 预注册方案 | [试跑报告](../experiments/rls-vs-aegis/PILOT_REPORT.md)、[预注册](../experiments/rls-vs-aegis/PREREGISTRATION.md)、[原始 JSONL](../experiments/rls-vs-aegis/pilot/pilot_raw.jsonl) |

完整复现运行 `./scripts/hermit.sh`。已存在全部六套产物时，运行 `python3 scripts/hermit-boot.py --benchmark 11`。后者不会编译刚修改的源代码。测试使用 QEMU TCG、ARM64 virt、单虚拟 CPU、512 MiB、无外部网卡。六种镜像逐轮轮换先后顺序，设单次 30 秒限时。

## 测量口径

- 计算样例和订单样例的代码及试验逻辑不同。比较组件时选 orders 为基线，各订单镜像的 Wasm 字节和摘要必须一致。
- 记录完整 ELF 文件长度和 llvm-size 的 .text 长度。前者包含元数据，后者也含业务测试和运行库。都不能直接代表可信代码行数。
- 用 llvm-nm 读取已定义符号，按指定命名空间计数。检查 TCP、回环实现、Virtio-FS 有无，以及内存文件系统保留情况。优化可能让多个实现共用同一符号。
- 从串口提取 Jumping into application 时间戳并转为毫秒，保留每轮值和中位数。该时间点早于业务执行，排除 QEMU 进程启动、装载和早期未计时阶段。
- 核对 AEGIS 输出、实际内核特性、统计任务状态、退出码和关机标记。失败的运行不能当作零耗时或从报告中静默剔除。当前验证器遇到失败会中止，目标目录中的旧报告可能仍然存在。

SDK v1 记录（macOS arm64, QEMU 11.1.4）里，订单双组件版本相对于基础订单镜像增加 354,536 字节 ELF、182,300 字节代码段（中位 17.506 vs 11.291 ms）。ABI v2 新记录（Linux x86_64, QEMU 8.2.2 TCG, Blood 0.0.25）里，`orders-both` 相对 `orders` 增加 356,200 字节 ELF、182,228 字节代码段（中位 27.414 vs 18.530 ms）；启用全部四类能力（`orders` + `secrets` + `network` + `storage`）的 Blood 多文件 `commerce` 镜像为 3,640,696 字节 ELF、1,776,556 字节 `.text`、中位 17.973 ms，且保持 0 TCP / 0 回环 / 0 Virtio-FS 符号。不同主机和 QEMU 版本的毫秒耗时不能直接跨平台对比。

## 规划中的四组实验

| 组 | 结构 | 当前缺口 |
|---|---|---|
| A | 普通 Rust 应用 | 建立等价业务和独立观测器 |
| B | 受限 Rust 加可信库 | 补入原先案例或定义可复现实验替代品 |
| C | Blood、Wasm、Aegis 原生平台 | 已有原型，需要生产等价的共同数据接口 |
| D | C 加 Hermit | 已有内存场景，需要与 C 对齐身份、数据和审计 |

预先固定业务需求、合成数据、预算、允许操作、模型版本和任务序列。方法上区分无工具的业务生成、可用 SDK 的生成和允许改可信实现的扩展任务。每次记录输入版本、程序摘要、工具版本、通过率、拒绝原因、可信事件、开发 token、人工干预和平台成本。只有相同测量定义的组可以直接比较。

## 核心研究指标

原始假设使用 R = Δ可信代码规模 / Δ业务代码规模。建议同时报告新增、删除、净变化与修改频率。净业务增量为零时 R 记作未定义，重写任务另报代码变动量。手写代码、生成代码、第三方依赖与策略文件分列，不能把复杂逻辑移动到配置文件后仍报告可信部分零增长。

单独度量功能覆盖、错误授权、错误拒绝、跨租户实际访问次数、运行成本、冷启动、稳态吞吐和内存峰值。为可信计算基列出按性质划分的依赖和可达操作。现有 ARM64 记录未包含完整吞吐、峰值内存或真实 AI 开发 token。

## 新记录发布

保留已有基线。新报告另取文件名，记录源代码版本或本地快照摘要、内核提交、工具链、硬件、命令、重复次数、异常与原始数据。更新根 README 中的表格和引用。若实验条件发生改变，在报告中明确指出不能直接比较的指标。
