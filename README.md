# Aegis

[架构手册](docs/README.md) · [AI 开发交接](AGENTS.md) · [研发路线图](docs/15-roadmap.md) · [架构决策](docs/adr/README.md)

Aegis 把 Blood 业务代码编译为独立 wasm32 模块，通过 Wasmi 调用可信宿主。正式实验目标是把 Hermit 作为库链接进应用。macOS 与 Linux 路径保留给开发、服务测试和对照实验。

## 应用、授权与执行

部署方维护 YAML 清单，应用作者只修改 Blood 业务逻辑。开发期和运行期共用一套 ABI v1 检查。即使应用绕过 SDK 自行产生 Wasm，运行时也会在启动函数执行前检查导入、query 签名和可选构造函数。

| 模块 | 职责 |
| --- | --- |
| [策略解析](src/policy.rs) | 拒绝未知配置，将清单编译为可用权限和预算 |
| [授权](src/grant.rs) | 将租户、数据源、截止时间、撤销状态和调用次数绑定到请求 |
| [接口约定](src/abi.rs) | 规定允许链接的接口与入口类型，供 SDK、构建器和执行器复用 |
| [Blood SDK](src/bin/aegis-sdk.rs) | 生成声明、包配置、链接白名单和机器可读接口说明 |
| [执行器](src/runtime.rs) | 配置 Wasmi、装配宿主函数、执行并限制模块 |
| [原生服务](src/service.rs) / [Hermit 入口](platform/hermit/src/main.rs) | 提供平台特有的身份来源、数据和启动流程 |

### 生成与校验 Blood SDK

```sh
cargo build --locked
target/debug/aegis-sdk generate examples/orders.yaml target/orders-sdk
./scripts/blood-build.sh orders
target/debug/aegis-sdk check examples/orders.yaml target/orders.wasm
# 负例会返回非零退出码，并在 stderr 输出 denied_import
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

generate 的目标目录必须尚不存在，父目录应存在。应用名使用小写 ASCII 字母开头，可含数字和下划线，长度上限 64。生成物包括 package.blood、aegis.blood、imports.txt 和 contract.json。示例保留前两份文件方便编辑器使用。构建脚本重新生成声明并比对，然后在临时目录中编译 lib.blood。修改部署清单后需要审阅并同步有变化的生成文件。

check 只做静态校验，不执行模块。成功时 stdout 输出接口说明，失败时 stderr 输出带 code 的 JSON。当前 ABI 只支持 query(i32) → i64 和可选的 env.aegis_order_cents(i32) → i64。SDK 不接收租户参数。业务正确性、实际数据访问和执行预算仍需运行时验证。

[演化回归](tests/evolution.rs)固定策略和数据源，按规则生成 100 个小型 Wasm 变体，分别在两个租户下运行。测试独立核对宿主读取记录、第二次调用被拒绝和撤销结果。这些变体来自参数化 WAT，未覆盖真实 AI 开发过程，也不构成形式化证明。

## Hermit 独立镜像

[镜像入口](platform/hermit/src/main.rs)将选定的 Blood 模块、清单、[授权逻辑](src/grant.rs)、[Wasmi 执行器](src/runtime.rs) 和 Hermit 静态链接或嵌入同一个 ARM64 ELF。引导器单独加载该 ELF。虚拟机内没有 Linux 或 macOS 用户空间，也不需要原生 Aegis 服务。

准备下文的 Blood 工具链、QEMU（qemu-system-aarch64）、Python 3、git、curl 和 shasum。已在 macOS arm64 上用 QEMU 11.1.4 的 TCG 模式验证。

```sh
rustup toolchain install nightly-2026-12-26 --profile minimal --component rust-src,llvm-tools
./scripts/hermit.sh
```

[脚本](scripts/hermit.sh)首次运行会获取[固定提交的 Hermit 内核](https://github.com/hermit-os/kernel/tree/78b970a3856e4d1cc97f1dc89f66ea33e270e5ca)和 [v0.5.8 引导器](https://github.com/hermit-os/loader/releases/tag/v0.5.8)，验证版本与引导器 SHA-256，编译 Blood 并先跑原生回归。随后以 aarch64-unknown-hermit 为目标构建标准库和内核，启动一颗虚拟 CPU、512 MiB 内存、无网卡的 QEMU 实例。

### 从清单选择组件

[构建器](src/bin/aegis-builder.rs)复用运行时的清单解析器。它检查二进制 Wasm 的导入授权及签名和 query 导出类型，然后从固定映射生成 Cargo 特性。application 只用作名称。未知内核字段及要求原生子进程的 isolate 配置会被拒绝。构建器不执行传入的 Wasm。

授权 orders、read 和 tenant 时，构建器选入订单读取函数，运行时仍检查授权。清单顶层 kernel 支持三个独立开关，省略时关闭。

| 开关 | 编译进镜像的组件 |
| --- | --- |
| `allocation_stats` | Hermit 分配统计任务 |
| `tcp_loopback` | net、smoltcp、tcp 和回环驱动 |
| `virtio_fs` | virtio 与 virtio-fs 共享文件系统驱动 |

这些开关不向 Blood 授予新的宿主调用。构建器仍拒绝网络和文件访问导入。所有测试均禁用了外部网卡，未挂载共享目录。

### ARM64 组件对照实验

[启动验证器](scripts/hermit-boot.py)用 llvm-size 读取代码段长度、用 llvm-nm 检查已定义符号，并核对启动的内核特性、业务结果、拒绝用例和正常关机。完整脚本交错启动六种镜像，每种 11 次。五个订单镜像使用逐字节相同的 Blood Wasm，计算样例单独验证；多原语 Blood 样例 `commerce` 另行 11 轮验证。详见[ABI v2 Linux x86_64 实测记录](benchmarks/hermit-abi-v2-linux-x86_64.json)、[SDK v1 macOS arm64 基线](benchmarks/hermit-sdk-v1.json)和[接入 SDK 前的基线](benchmarks/hermit-arm64.json)。

| 清单 | ELF 字节 | .text 字节 | 进入应用中位数（ms） | TCP / 回环 / Virtio-FS / 内存文件系统符号数 |
| --- | ---: | ---: | ---: | --- |
| [compute](examples/compute.yaml) | 3,496,824 | 1,699,980 | 18.862 | 0 / 0 / 0 / 69 |
| [orders](examples/orders.yaml) | 3,548,448 | 1,723,788 | 18.530 | 0 / 0 / 0 / 69 |
| [orders-stats](examples/orders-stats.yaml) | 3,579,840 | 1,740,760 | 21.658 | 0 / 0 / 0 / 69 |
| [orders-tcp](examples/orders-tcp.yaml) | 3,744,696 | 1,828,308 | 22.680 | 17 / 4 / 0 / 69 |
| [orders-fs](examples/orders-fs.yaml) | 3,729,088 | 1,815,984 | 22.392 | 0 / 0 / 94 / 69 |
| [orders-both](examples/orders-both.yaml) | 3,904,648 | 1,906,016 | 27.414 | 16 / 3 / 88 / 69 |
| [commerce](examples/commerce.yaml) | 3,640,696 | 1,776,556 | 17.973 | 0 / 0 / 0 / 69 |

**裁剪边界**　关闭 TCP 和 Virtio-FS 可移除这两组可选代码。固定版本的 [Hermit 启动流程](https://github.com/hermit-os/kernel/blob/78b970a3856e4d1cc97f1dc89f66ea33e270e5ca/src/rt.rs#L47-L51)仍初始化[基础文件系统](https://github.com/hermit-os/kernel/blob/78b970a3856e4d1cc97f1dc89f66ea33e270e5ca/src/fs/mod.rs#L345-L399)。所有镜像都含内存文件系统。符号数按命名空间匹配已定义符号，会受内联和链接优化影响。代码段大小不能直接换算成可信代码行数或运行时内存。

时间取自 Hermit 串口的 Jumping into application 时间戳，排除 QEMU 启动与早期未计时的引导阶段。它随模拟器和宿主负载波动，不能直接外推到物理机。每台虚拟机限时 30 秒，Wasm 内部使用 fuel、线性内存限制和调用边界时间检查。

每个变体保存在 `target/hermit/<变体>/`，包含 aegis.elf、manifest.yaml、module.wasm、plan.json 和最近一次串口输出 serial.log。引导器为 `target/hermit/loader.elf`，最新报告为 `target/hermit/benchmark.json`。首次构建后可单独重建或复测。

```sh
target/debug/aegis-builder examples/orders-both.yaml target/orders.wasm target/hermit/orders-both
python3 scripts/hermit-boot.py orders-both
python3 scripts/hermit-boot.py --benchmark 11
```

镜像入口仍使用两套内置测试程序。计算镜像执行 2 的幂运算，订单镜像执行四次查询及预算耗尽、授权撤销、未授权导入三项拒绝测试。镜像内没有原生父进程、SQLite、套接字、持久审计或操作系统 UID 身份，租户由测试代码提供。

## 原生运行

Rust 测试使用 Cargo，服务测试需要能绑定 Unix 套接字。Blood 演示另外需要 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)、支持 wasm32 的 Clang 和 wasm-ld。可通过 BLOOD_CC 和 BLOOD_WASM_LD 指定绝对路径。[构建脚本](scripts/blood-build.sh)也会查找 Rust 自带的 wasm-ld。本机 Blood 解压于 target/toolchain，备用 Zig 编译器可用以下命令安装。cargo clean 会清除这些本地工具和演示数据库。

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
cargo test --locked
./scripts/smoke.sh
target/debug/aegis examples/orders.yaml target/orders.wasm alpha 42
```

四参数 CLI 使用可信操作者给出的模拟租户。订单 42 对 alpha 和 beta 分别返回 1250、9800 分，订单 99 分别返回 -1、700。宿主对不存在和其他租户的记录都返回 -1。模块可能编造结果，调用方不能将其用于授权。

### 调用边界

- [Blood 订单模块](examples/orders/lib.blood)导出 query(i32) → i64，导入 env.aegis_order_cents(i32) → i64。宿主仅在清单授权时提供该函数。没有接入 WASI。
- [父进程](src/main.rs)读取最多 16 KiB 的清单，绑定租户、数据源、额度和截止时间。[工作进程](src/worker.rs)读取最多 4 MiB 的模块，向父进程请求数据时只传订单号。订单数据源保留在父进程。
- 示例预算为 128 个 64 KiB 线性内存页、100000 fuel 和一次宿主调用。启动函数与查询共享调用预算，未命中也计费。限制一个内存和一张最多 4096 项的表。
- timeout_ms 允许 1 至 60000，默认 5000。父进程从授权开始计时，超时终止并回收子进程。日志写入和操作系统调度可能延迟退出。Grant::revoke 拒绝后续访问，无法收回已交付数据。直接调用库函数 run 或 Grant::run 只在调用边界检查时间和撤销。
- 结果写入 stdout，JSON 行审计写入 stderr。orders.read 的 allowed 表示允许查询，不区分是否命中。审计不记录订单号、金额和模块内容。

### 本地服务与持久审计

```sh
./scripts/service-smoke.sh
```

[服务演示](scripts/service-smoke.sh)需要 sqlite3，在 target 下创建目录，用 [SQLite 表结构](examples/schema.sql)初始化数据库，将当前 UID 绑定到 alpha，启用隔离并验证两次查询和审计记录。常驻服务需要管理员准备好数据库、模块与清单。

```sh
target/debug/aegis serve deploy/policy.yaml deploy/orders.wasm deploy/orders.db deploy/api.sock
# 另一个终端
target/debug/aegis query deploy/api.sock 42
```

[服务](src/service.rs)启动时固定清单，每次请求按指定路径加载模块。客户端发送一个小端 i32 订单号。服务通过 getpeereid 或 SO_PEERCRED 读取对端 UID，在同一条 SQL 里检查租户绑定和订单归属。审计插入失败时不交付结果。数据库管理员仍可修改历史，未实现防篡改或轮转。

套接字权限为 0600。此演示不能区分共用 UID 的人或约束能直接修改数据库的进程。服务顺序处理连接，加 --once 可处理一次后退出。常驻进程中断后可能留下套接字文件，重启应先确认旧进程已经退出。

### 原生平台隔离

在 capabilities.compute 下设置 `isolate: true`，工作进程读取模块后、解析 Wasm 前禁用核心转储并应用[平台限制](src/isolation.rs)。启用失败会拒绝执行，进程内 API 也拒绝此设置。省略时关闭平台限制，Wasmi 预算仍生效。

macOS 已验证 PureComputation 沙箱，依赖弃用的 sandbox_init，受限环境可能无法叠加。尚无进程总内存限制。Linux 路径设置 512 MiB RLIMIT_AS 和 no_new_privs，未限制网络和文件系统，尚未实机验证。仍需信任构建环境、部署目录、父进程和 Wasmi。
