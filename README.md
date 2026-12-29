<p align="center"><img src="docs/aegis.png" width="120" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><strong>业务代码传订单号，宿主决定它能查谁的订单。</strong></p>
<p align="center">简体中文 · <a href="README.en.md">English</a> · <a href="docs/README.md">架构手册</a> · <a href="docs/02-threat-model.md">威胁模型</a></p>

Aegis 是一个用 Rust 编写的 WebAssembly（Wasm）运行时原型。它让你在同一套服务里运行不受信任的业务模块，同时把租户身份、数据访问和资源限制交给宿主管理。

假设两家公司都在用你的订单系统。它们各自有一笔 42 号订单，只有乙公司有 99 号订单。运行[同一段查询代码](examples/orders/lib.blood)，结果应该是这样。

| 订单号 | 甲公司 `alpha` | 乙公司 `beta` |
| --- | --- | --- |
| 42 | 1250 分 | 9800 分 |
| 99 | `-1`（查不到） | 700 分 |

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

关键在于 `Data.cents(id)` 只接受订单号。即使有人把代码改成永远查询 99 号，甲公司得到的仍是 `-1`。在本地服务里，宿主根据已绑定的操作系统用户确定租户，再按租户和订单号一起查询。

## 快速开始

### 1. 只用 Rust 验证租户隔离

在 Linux 或 macOS 上安装支持 2024 edition 的[稳定版 Rust](https://rustup.rs/)，在仓库根目录运行以下命令。第一次运行时 Cargo 会下载依赖。

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

看到 `tenant_is_bound_by_host ... ok` 就表示测试通过。[这个测试](tests/runtime.rs)用一组更小的数据，主动把模块改成固定读取租户 b 的 2 号订单。它检查 b 能读到 33 分，而 a 只能得到 `-1`。无需安装 Blood 或启动数据库。

### 2. 运行上面的订单示例

将 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) 的 `blood` 可执行文件放到 `PATH` 或 `target/toolchain/blood`。还需要能编译到 wasm32 的 C 编译器。下面用 pip 把 Zig 安装到构建脚本会自动查找的目录。

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

[脚本](scripts/smoke.sh)会编译模块并逐项核对以下结果。JSON 审计记录写入标准错误流。

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

### 3. 换一份清单，看宿主拒绝加载

保留刚编译好的模块，改用[只允许计算的清单](examples/compute.yaml)检查它。

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**预期命令失败。** 模块需要导入订单查询函数，清单没有授予这项权限。SDK 可以提前发现问题，运行时加载模块时也会独立检查。

## 权限如何生效

[订单清单](examples/orders.yaml)由部署者提供。它允许按租户只读订单，并把每次请求限制为一次宿主调用。启动函数如果用掉了这次机会，查询函数就不能再读一次。

```yaml
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 128
    fuel: 100000
    host_calls: 1
    timeout_ms: 2000
```

`memory_pages` 限制 Wasm 线性内存，128 页相当于 8 MiB。`fuel` 限制计算量，防止死循环耗尽资源。原生命令行工具还会监督工作进程的运行时间。

[commerce 示例](examples/commerce/)展示了四类操作。每一类都需要清单单独授权。

| Blood 接口 | 宿主负责什么 |
| --- | --- |
| `Data.cents` | 按当前租户查订单，金额以分为单位 |
| `Secret.mac` | 用宿主保管的密钥计算 HMAC，模块只拿到结果 |
| `Network.call` | 只接受预先配置的操作名，检查数据是否允许发往目标 |
| `Storage.put/get/delete` | 隔离租户对象，执行配额，保留数据的敏感标签 |

**能查订单，也能调用外部接口，就能把订单发出去吗？** 还需要一条允许这种数据流向的规则。即使查询没有命中，宿主也会标记本次请求。[信息流测试](tests/flow.rs)会检查模拟接收端实际收到的消息数是否为零。

## 继续探索

| 目标 | 从这里开始 |
| --- | --- |
| 运行本地服务 | 完成第 2 步后运行 `./scripts/service-smoke.sh`。需要 SQLite 命令行工具、Unix 套接字和受支持的进程隔离机制。CLI 里的租户参数只用于演示，服务使用系统用户身份并将审计写入 SQLite。 |
| 编写业务模块 | 对照 [Blood SDK](docs/09-blood-sdk.md) 和[清单规范](docs/05-manifest-spec.md)，运行 `./scripts/blood-build.sh commerce` 构建多文件示例。 |
| 研究独立镜像 | 查看 [Hermit 构建流程](docs/11-builder.md)、[基准方法](docs/14-benchmarks.md)和 [ARM64 镜像实测数据](benchmarks/hermit-abi-v2-linux-x86_64.json)。 |
| 检查安全假设 | 阅读[安全不变量](docs/03-security-invariants.md)，对照 [Verus 证明](verification/verus/)和[验证脚本](scripts/verify-verus.sh)。 |

## 使用边界

Aegis 目前适合研究和原型验证。示例使用合成密钥和内存模拟的网络，数据库接口只演示订单读取。Hermit 镜像完成内置检查后就关机。真实密钥管理、外部网络和常驻服务需要额外集成与验证。形式化证明只覆盖部分规则，侧信道不在当前保证范围内。

## 参与贡献

RealWorld、Ghost 和 ERP 应用、专用网关及依赖业务清单的测试已迁入独立仓库 `blood-safe-conformance`。将两个仓库放在同一父目录下，按照验证仓库的 README 运行端到端测试。

欢迎从一个能复现问题的测试开始。涉及权限时，请同时展示允许和拒绝的情况，并检查宿主实际读取或发送了什么。提交前在仓库根目录运行以下检查。完整测试需要本地 Unix 套接字。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

[开发指南](AGENTS.md) · [架构决策](docs/adr/README.md) · [运行时源码](src/runtime.rs)
