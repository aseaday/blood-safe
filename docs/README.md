# Aegis 架构手册

从压缩包接手请先看[离线源码交接说明](HANDOFF.md)。

这套文档对应仓库中的 ABI v1 原型。新接手的开发者先读 [AGENTS.md](../AGENTS.md)，按 [README](../README.md) 启动，再按任务进入下列章节。若描述与代码不一致，以可复现行为记录现状，用测试固定差异，再决定修复实现还是修订设计。

**标记约定**　“已实现”指有源码路径。“已验证”指有对应的测试、记录或明确的实验环境。“设计”描述尚未交付的接口与性质。“研究假设”需要实验或证明。各章的未来字段和伪代码均不能直接当作有效配置。

| 章节 | 要回答的问题 |
|---|---|
| [00 愿景](00-vision.md) | 研究目标、成功条件、非目标是什么 |
| [01 总体架构](01-architecture.md) | 代码怎样构建、加载、授权和交付结果 |
| [02 威胁模型](02-threat-model.md) | 哪些输入不可信、系统依赖谁 |
| [03 安全不变量](03-security-invariants.md) | 每项性质由谁执行、如何回归、有哪些例外 |
| [04 能力模型](04-capability-model.md) | 如何签发、扣费、撤销与限制委托 |
| [05 Manifest 规约](05-manifest-spec.md) | 当前解析器实际接受什么 |
| [06 可信原语](06-trusted-primitives.md) | 六类能力的边界、平台支持与演进方式 |
| [07 信息流控制](07-information-flow.md) | 多种授权组合时如何处理敏感信息外发 |
| [08 Wasm 与平台协议](08-wasm-runtime.md) | 调用签名、生命周期、IPC 和错误语义 |
| [09 Blood SDK](09-blood-sdk.md) | 如何生成接口、诊断权限、开发应用 |
| [10 Library OS](10-library-os.md) | Hermit 如何成为应用的一部分，哪些组件可裁剪 |
| [11 Builder](11-builder.md) | 输入、特性映射、构建契约和产物怎样对应 |
| [12 形式化验证](12-formal-verification.md) | 哪部分适合先证明，哪些假设仍在模型之外 |
| [13 AI 持续演化](13-ai-evolution.md) | 如何替换业务模块和迁移状态 |
| [14 实验协议](14-benchmarks.md) | 如何复测已有数据及建立四组对照 |
| [15 路线图](15-roadmap.md) | 下一步改什么、怎样验收、有哪些阻塞 |
| [架构决策记录](adr/README.md) | 关键决定的理由、代价和重审条件 |

## 当前可以依赖的开发基线

- 已实现 ABI v1（纯计算、订单读取）与 ABI v2 有界线性内存缓冲区协议（Secret、Network 内存替身、Storage 内存/SQLite 持久后端），以及请求级信息流判定（M1）、单调会话时代、能力委托（F04）、状态迁移器与可核验发布记录链。
- 已验证原生 Linux x86_64 全部 49 项 Rust 测试、Unix 套接字 SQLite 服务隔离、多文件 Blood ABI v2 样例（[`examples/commerce/`](../examples/commerce/lib.blood)）、ARM64 Hermit 6×11 矩阵 + `commerce` 11 轮 QEMU 启动实测（[`benchmarks/hermit-abi-v2-linux-x86_64.json`](../benchmarks/hermit-abi-v2-linux-x86_64.json)），以及独立 Verus 机器检查证明（[`verification/verus/grant_core.rs`](../verification/verus/grant_core.rs)，`11 verified, 0 errors`）。
- 尚未交付生产上线配套（真实 KMS 托管、真实受控外网评估、外部身份认证服务、非对称制品签名与组织审批流水线、侧信道防护以及真实大模型多轮长期演化 token 数据）。
- 文档分工为本手册记录设计和依据，根 README 提供运行方法，AGENTS.md 指导开发。一个新功能从“设计”转为“已验证”时，应补上源码位置、失败测试和适用平台。
