# 15 路线图与接手任务

方向已确定为继续整体架构，保留 Hermit 作为正式目标和对照环境。当前最值得先解决的问题是扩展新的可信操作时，如何保证未获批的信息不能经过多个接口组合流出。下面是建议的工作顺序，不代表用户已批准新增任何真实权限。

## 第一项可以独立完成的任务

**在纯 Rust 层实现请求级信息流判定与模拟出口。** 不修改 Hermit 内核，不接入真实网络，不读取任何密钥。先为未来的 Secret 和 Network 留出可以测试的共同约束。

1. 阅读[信息流设计](07-information-flow.md)、[Grant](../src/grant.rs)和[演化测试](../tests/evolution.rs)。记录当前缺口，特别是没有跨请求标签和受控出口。
2. 建议从新文件 src/flow.rs 和 tests/flow.rs 开始。建模来源、可信接收者、用途和允许组合，用合成主体与内存事件记录器测试。
3. 首先验证“读与发分别授权，但没有组合许可”时实际发送次数为零。再覆盖未命中、错误目的地、跨租户、撤销、重试和唯一允许的固定公开载荷。
4. 接入请求时保证同一授权更换模块后不会清空来源。处理并发前先建立保守、可说明的串行判定边界。不得把可写标签交给 Wasm。
5. 验收时展示实际记录的允许和拒绝事件、原有订单与计算用例回归结果、对 ABI 和性能的影响。若只有纯模型，文档必须继续标注运行时未强制执行。

## 交付进度

| 里程碑 | 当前状态 | 源码与验证证据 | 剩余工作 |
|---|---|---|---|
| M1 组合授权 | 已实现并验证 | [`src/flow.rs`](../src/flow.rs)、[`tests/flow.rs`](../tests/flow.rs)、[ADR 0005](adr/0005-flow-control.md) | 侧信道界定 |
| M2 Secret | 已实现并验证 | [`src/secret.rs`](../src/secret.rs)、[`tests/primitives.rs`](../tests/primitives.rs) | 真实 KMS 托管评估 |
| M3 Network | 已实现并验证（内存替身） | [`src/network.rs`](../src/network.rs)、[`tests/primitives.rs`](../tests/primitives.rs) | 真实外联与重定向策略另行评估 |
| M4 Storage 与迁移 | 已实现并验证（内存 + SQLite） | [`src/storage.rs`](../src/storage.rs)、[`src/migration.rs`](../src/migration.rs)、[`tests/phase5_persistence_identity_release.rs`](../tests/phase5_persistence_identity_release.rs) | 按业务接入外部存储实现 `StorageBackend` |
| M5 平台一致性与 Blood ABI v2 | 已实现并验证 | [`src/parity.rs`](../src/parity.rs)、[`examples/commerce/`](../examples/commerce/lib.blood)、[`benchmarks/hermit-abi-v2-linux-x86_64.json`](../benchmarks/hermit-abi-v2-linux-x86_64.json) | 真实外部身份与远程审计在 Hermit 上落地 |
| 身份时代、委托与发布链 | 已实现并验证 | [`src/identity.rs`](../src/identity.rs)、[`src/delegation.rs`](../src/delegation.rs)、[`src/release.rs`](../src/release.rs)、[ADR 0007](adr/0007-delegation.md) | 生产非对称签名与组织审批流水线 |
| 形式化验证 | Verus 机器证明 + 差分验证已通过 | [`verification/verus/grant_core.rs`](../verification/verus/grant_core.rs)（11 verified, 0 errors）、[`tests/formal_model.rs`](../tests/formal_model.rs) | 并发线性化点与更广原语集合建模 |
| M6 演化研究 | 四组基准与基线数据已就绪 | [`tests/evolution_suite.rs`](../tests/evolution_suite.rs)、[`benchmarks/m6-evolution-baseline.json`](../benchmarks/m6-evolution-baseline.json) | 运行多轮真实大模型演化实验收集长期 token 数据 |

## 需要显式决策的事项

- ABI v1 仅有标量。新增不透明句柄或字节缓冲区前，先定义所有权、生命周期、长度、调用失败与清理语义。
- 委托、跨租户共享、外部身份映射以及信息降级均改变信任边界。先更新威胁模型和 ADR，再开放能力。
- 生产发布仍缺少策略审批、签名绑定、不可变发布、真实身份服务、可靠审计与回滚。镜像可启动并不等同于就绪上线。
- 尚未承诺完全移除内存文件系统。只有在明确收益和维护成本后再重新评估内核补丁。

## 每轮交接记录

在交付说明或对应任务记录中给出本轮目标、修改的信任边界、受影响的不变量、具体命令与结果、未运行验证及原因、数据文件位置、下一个最小任务。改变长期方向时同步更新本页和相关决策记录，避免后续代理只依赖历史对话。
