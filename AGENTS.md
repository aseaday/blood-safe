# Aegis 开发交接

适用于整个仓库。进入子目录时也读最近的 AGENTS.md，特别是 [Blood 订单包](examples/orders/AGENTS.md)。对用户用中文，代码标识符沿用现有英文。优先服从当前用户任务，路线图只用于选择未指定的下一步。

## 第一次接手

1. 在仓库根目录运行 `git status --short --branch`，保留已有改动。交接压缩包可能没有 Git 历史。不要用清理命令重建工作区，根目录的 target 可能还放有本机 Blood 工具链与实验数据库。
2. 读[文档索引](docs/README.md)、[总体架构](docs/01-architecture.md)、[安全不变量](docs/03-security-invariants.md)和[下一任务](docs/15-roadmap.md)。再按下表找代码。当前优先级是应用安全架构，Hermit 保留为运行平台和回归基线。
3. 先用现有测试重现行为。缺少权限、工具或依赖时，单独记录未跑项。原生测试可独立于 Blood、Hermit 与 QEMU 运行。
4. 实现前写清此次改变的可观察行为、影响的授权决定和拒绝路径。交付时给出修改文件、实际验证结果、已知限制和接续点。不要把计划能力写成已有保证。

## 按任务定位

| 任务 | 先看 | 重点回归 |
|---|---|---|
| Blood 业务 | examples/应用名/lib.blood、[SDK](docs/09-blood-sdk.md) | 对应包的 blood check、blood test、scripts/blood-build.sh |
| 清单与授权 | src/policy.rs、src/grant.rs、[能力模型](docs/04-capability-model.md) | runtime、evolution、service |
| 新宿主操作 | src/abi.rs、src/runtime.rs、src/bin/aegis-sdk.rs、src/bin/aegis-builder.rs | sdk、Builder 单测、越权导入、错误签名、启动阶段 |
| 原生平台 | src/main.rs、src/worker.rs、src/service.rs、src/isolation.rs、examples/schema.sql | cli、service、service-smoke |
| 镜像与内核配置 | platform/hermit、scripts/hermit.sh、scripts/hermit-boot.py | Builder 特性映射、目标编译、串口与符号验证 |
| 研究和实验 | tests/evolution.rs、benchmarks、[实验协议](docs/14-benchmarks.md) | 标明输入、样本数、工具版本与计时边界 |

## 必须保持的边界

- 将整个 Wasm 模块视为不可信，包括启动函数、构造函数和返回值。运行时独立执行 ABI 检查。SDK、Blood 的 needs 声明、链接白名单都不能代替运行时判定。
- 业务改动只修改业务源和相关测试。不要为了让示例通过而扩大清单、开放 WASI、关闭隔离、修改期望值或补发 Grant。部署权限改变应单独说明。
- 身份从可信会话进入 Grant。宿主函数不能让模块选择租户、文件路径、原始密钥或任意外发目标。新增敏感来源或出口先读[信息流设计](docs/07-information-flow.md)。
- 可选内核特性不能隐式赋予 Wasm 权限。禁止把清单里的任意字符串直接传成 Cargo 特性、编译参数或 shell 命令。保持无 orders 特性的 Hermit 计算镜像可用。
- 每次增加操作，同时检查策略、ABI、SDK、运行时链接、可信执行点、原生 IPC、审计、Hermit 支持与拒绝测试。未实现的平台在构建或加载时拒绝，避免静默降级。
- examples 下的 package.blood 和 aegis.blood 是生成快照。改生成器后先生成到全新目录，比对后同步。scripts/blood-build.sh 只复制 lib.blood，多文件业务需要同时调整构建脚本。
- 不将密钥或真实客户数据放入清单、Wasm、ELF、日志、测试或交接包。不要编辑 target 下的内核副本作为正式改动。

## 验证命令

从仓库根目录执行。Rust 项目使用 2024 edition。已验证环境为 macOS arm64。完整原生测试需要能创建本地 Unix 套接字。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

只跑核心与工具测试可用以下命令。它不会执行 Unix 套接字集成测试。

```sh
cargo test --locked --lib --bins --test runtime --test sdk --test evolution --test cli
```

按改动追加相应验证。首次环境准备见 [README](README.md)。缓存足够时可对 Cargo 使用 --offline。根项目与 platform/hermit 各有锁文件。

```sh
./scripts/smoke.sh
./scripts/blood-build.sh compute
./scripts/service-smoke.sh
./scripts/hermit.sh
cargo fmt --manifest-path platform/hermit/Cargo.toml --check
```

service-smoke 需要 sqlite3、Unix 套接字和平台隔离，先生成 target/orders.wasm。Hermit 脚本首次获取内核、引导器和交叉编译依赖。普通 cargo test 不覆盖这条路径。若仅重启已有镜像，不能宣称已验证刚改过的源码。

## 交接完成条件

变更涉及权限时，至少覆盖一条允许、一条拒绝和一条不可信模块替换路径。在宿主观测真实访问，不能只断言模块返回值。变更契约时同步更新 [Manifest](docs/05-manifest-spec.md)、[ABI](docs/08-wasm-runtime.md)或对应章节。影响信任边界、默认策略、协议兼容性的决定放入 [ADR](docs/adr/README.md)。实验基线另存新文件，保留原始数据和失败样本说明。
