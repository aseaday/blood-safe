# 离线源码交接说明

此说明面向拿到本地快照、没有历史对话的接手者。快照包含源码、两个 Cargo 锁文件、脚本、Blood 样例、测试、架构手册和两套历史基准。包内没有 Git 历史、编译产物、Rust 依赖缓存、Blood 工具链、Hermit 内核副本、引导器、用户数据或运行时数据库。首次安装依赖通常需要网络。

## 最短接手路径

1. 解压到新的空目录，在包含 Cargo.toml 和 [AGENTS.md](../AGENTS.md) 的根目录执行命令。不要将快照直接覆盖已有工作目录。
2. 阅读[架构总览](01-architecture.md)和[不变量](03-security-invariants.md)。运行以下命令确认策略、执行和演化用例。
3. 根据具体任务再配置 Blood、原生服务或 Hermit。可用的完整命令见[根 README](../README.md)。若只有 Rust 工具链，不必先解决 QEMU 才能改权限逻辑。
4. 先处理[路线图首项](15-roadmap.md)或用户指定的新任务。完成后说明实际跑了哪些测试、还有哪些平台没有验证。

```sh
rustc --version
cargo --version
cargo test --locked --lib --bins --test runtime --test sdk --test evolution --test cli
cargo test --locked --test service
```

第二组测试需要 Unix 套接字权限。平台基线为 macOS arm64，Rust 1.93.0、Blood 0.0.25、QEMU 11.1.4。Hermit 使用 nightly-2026-12-26。Windows 没有原生 Unix 服务适配器。

## 常见误判

| 现象 | 先核对 |
|---|---|
| 只有远端仓库却没有项目文件 | 当前初始交接基于本地工作区。确认是否拿到了完整快照或后续已发布的提交 |
| 找不到 hermit 路径依赖 | 先按 [Builder](11-builder.md) 准备内核和工具链 |
| SDK generate 失败 | 父目录要存在，输出目录必须是全新路径，应用名需合法 |
| 快照比对失败 | 检查 package.blood、aegis.blood 和策略的差异，保留手写业务逻辑 |
| service 测试报 Operation not permitted | 确认环境是否允许 Unix 套接字，区分普通服务测试和要求系统沙箱的服务演示 |
| 运行镜像显示 PASS 但代码改动无效 | 单独执行 Python 只是重启已有 ELF，先从新的模块和清单重建 |
| 看见 TCP 特性却无法调用网络 | 当前未向 Wasm 开放网络原语，这是预期行为 |

交接快照不等于已签名的发布包。源码变更后应更新相应章节和验证记录，重新生成交接物。保留工作区已有内容，未经授权不要发布到远端。
