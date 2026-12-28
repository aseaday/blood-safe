# Aegis (`blood-safe`)

> **面向持续演化的 Blood 业务代码的能力安全运行时、开发 SDK 与 Hermit Library OS 实验平台**

[架构手册](docs/README.md) · [开发交接](AGENTS.md) · [安全不变量](docs/03-security-invariants.md) · [研发路线图](docs/15-roadmap.md) · [架构决策（ADR）](docs/adr/README.md)

---

## 这是什么？

当业务代码由人类或 AI 持续快速改写时，如何确保**即使业务模块本身完全不可信**，它也绝不会越权访问其他租户的数据、泄露密钥、耗尽资源，或把敏感信息悄悄发往外部？

**Aegis** 将业务代码（使用 [Blood](https://github.com/anomalyco/blood) 编写）编译为独立的 `wasm32` 模块，通过 [Wasmi](https://github.com/wasmi-labs/wasmi) 在可信 Rust 宿主中受控运行，并支持原生进程与 **Hermit ARM64 独立内核镜像（Library OS）** 两种执行形态：

```text
  Blood 业务代码（不可信，持续演化）
        │  aegis-sdk 生成类型安全绑定 + 静态 ABI 校验
        ▼
  wasm32 模块（无 WASI、无裸路径、无任意 Socket）
        │  ABI v1（标量）/ ABI v2（≤ 4 KiB 有界线性内存缓冲）
        ▼
  Aegis 可信核心（Rust）
   ├─ Manifest 策略解析 & Grant 租户/预算/撤销/会话时代绑定
   ├─ 请求级信息流控制（M1：读前染污、跨模块替换保留标签）
   ├─ 可信原语：Data / Secret / Network / Storage / Delegation / Migration
   └─ 形式化验证：Verus 机器检查证明（11 verified, 0 errors）+ 9,330 状态差分验证
        │
        ├──▶ 原生平台：隔离工作进程、Unix 套接字服务、可插拔后端（自带内存 & SQLite 示例）
        └──▶ Hermit Library OS：按清单裁剪组件，打包为可验证的 ARM64 独立 ELF 镜像
```

---

## 5 分钟快速上手

### 1. 只跑原生 Rust 核心与测试（零外部工具链依赖）

无需安装 Blood、QEMU 或 Verus，克隆仓库即可直接运行全部 **49 项** 单元与集成测试：

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

> 仅需测试无 Unix 套接字环境的核心逻辑时，可运行：
> `cargo test --locked --lib --bins --test runtime --test sdk --test flow --test primitives --test formal_model`

### 2. 编译并运行 Blood 业务样例

需要 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)（解压至 `target/toolchain/`）、`wasm-ld`（脚本会自动查找 Rust 自带版本）与支持 `wasm32` 的 C 编译器（可选安装 `python3 -m pip install --target target/toolchain/cc ziglang==0.14.1`）。

```sh
# 1）ABI v1 订单查询端到端冒烟测试
./scripts/smoke.sh
target/debug/aegis examples/orders.yaml target/orders.wasm alpha 42
# stdout: 1250（alpha 的订单 42）

# 2）纯计算最小权限样例
./scripts/blood-build.sh compute

# 3）ABI v2 多文件 Blood 样例（同时使用 Data / Secret / Network / Storage）
./scripts/blood-build.sh commerce
target/debug/aegis-sdk check examples/commerce.yaml target/commerce.wasm
```

负例校验（用无订单权限的 `compute.yaml` 去检查需要读订单的模块，返回非零退出码并在 `stderr` 输出结构化 JSON 错误 `denied_import`）：

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

### 3. 运行原生隔离服务与持久审计演示

需要 `sqlite3` 与 Unix 套接字支持：

```sh
./scripts/service-smoke.sh
```

脚本会在 `target/` 下初始化临时数据库，把当前系统 UID 绑定到租户 `alpha`，开启工作进程平台隔离（`isolate: true`），执行两次查询并核对 SQLite 审计记录（审计写入失败时拒绝交付结果）。

### 4. 构建并在 QEMU 启动 Hermit ARM64 独立镜像

需要 `qemu-system-aarch64`、Python 3 和 `nightly-2026-12-26`：

```sh
rustup toolchain install nightly-2026-12-26 --profile minimal --component rust-src,llvm-tools

# 首次运行自动拉取固定提交的 Hermit 内核与 v0.5.8 引导器（SHA-256 校验），
# 构建 6 种组件矩阵并交错启动 11 轮基准测试：
./scripts/hermit.sh

# 单独打包并启动 Blood 多文件 ABI v2 镜像（orders + secrets + network + storage）：
./scripts/blood-build.sh commerce
target/debug/aegis-builder examples/commerce.yaml target/commerce.wasm target/hermit/commerce
python3 scripts/hermit-boot.py commerce
```

### 5. 运行独立 Verus 形式化机器证明

普通 `cargo build` 不依赖 Verus。运行独立验证脚本（自动校验 SHA-256 并执行证明）：

```sh
./scripts/verify-verus.sh
# verification results:: 11 verified, 0 errors
```

---

## 开发者能用到哪些原语？

### 业务开发者（Blood 侧）

部署方编写 YAML 清单，[`aegis-sdk`](src/bin/aegis-sdk.rs) 为 Blood 业务包生成 `package.blood` 与 `aegis.blood`。业务代码**全程无需 `std.Unsafe`**，且只能调用清单显式授权的 `extern service`：

| 类别 | Blood 接口（自动生成在 `aegis.blood`） | 语义 |
| --- | --- | --- |
| **唯一入口** | `@export("query") pub fn query(arg: i32) -> i64 needs { ... }` | 接收 `i32` 入参，返回 `i64` |
| **Data** | `Data.cents(id: i32) -> i64` | 查当前租户订单金额（分）；未命中或跨租户返回 `-1` |
| **Secret** | `Secret.mac(op: [u8], msg: [u8], mut out: [u8]) -> i32` | 按白名单操作名计算 32 字节 HMAC-SHA256，原始密钥永不可见 |
| **Network** | `Network.call(op: [u8], req: [u8], mut out: [u8]) -> i32` | 按清单预定义目录名发受控请求，经信息流与预算检查后写回响应 |
| **Storage** | `Storage.get(key: [u8], mut out: [u8]) -> i32` | 读同租户逻辑对象（自动继承持久来源标签）；不存在返回 `-1` |
| **Storage** | `Storage.put(key: [u8], val: [u8]) -> i32` | 原子配额写入/覆盖逻辑对象并持久化当前来源标签，返回版本号 |
| **Storage** | `Storage.delete(key: [u8]) -> i32` | 删除同租户逻辑对象并释放配额，返回 `1` 或 `0` |

示例（摘自多文件包 [`examples/commerce/lib.blood`](examples/commerce/lib.blood)）：

```blood
@export("query")
pub fn query(mode: i32) -> i64 needs { Data, Secret, Network, Storage } {
    if mode == 1 {
        let _cents = Data.cents(42)
        let out: [u8; 32] = [0; 32]
        let n = Secret.mac(b"sign_receipt", b"order:42", mut out)
        if n < 4 { -1 } else { decode_u32_le(out) }
    } else {
        Storage.put(b"receipt.42", b"0123456789abcdef").to_i64()
    }
}
```

> **业务代码刻意接触不到**：租户 ID、`Grant`/委托句柄、信息流污点标签、原始密钥、SQL/磁盘路径、URL/Socket、WASI、系统时钟和环境变量。

### 宿主集成开发者（Rust 侧）

核心运行时通过 Trait 与具体存储/网络/密钥系统**完全解耦**，不绑定 SQLite——你可以无缝接入自己的 PostgreSQL、MySQL、Redis、S3 或 KMS：

- 数据查询：[`OrderStore`](src/grant.rs)
- 租户对象存储：[`StorageBackend`](src/storage.rs)（内置内存版 `MemoryStorageBackend` 与原生可选单机持久版 `SqliteStorageBackend`）
- 密钥托管：[`SecretBackend`](src/secret.rs)（内置合成密钥 `MemorySecretBackend`）
- 受控外发：[`NetworkBackend`](src/network.rs)（内置内存传输替身 `MemoryNetworkBackend`）
- 单调会话时代：[`SessionVerifier`](src/identity.rs) / `SessionRegistry`
- 高级可信能力：[`FlowContext`](src/flow.rs)（请求级信息流与可信降级）、[`DelegatedGrant`](src/delegation.rs)（F04 权限缩窄与预算守恒）、[`migrate_tenant`](src/migration.rs)（带标签保留与回滚的租户状态迁移）、[`ReleaseStore`](src/release.rs)（SHA-256 防篡改发布记录与原子回滚）、[`Grant::run_with_stats`](src/lib.rs)（本地 fuel/内存/调用诊断）。

---

## 常用工具与命令速查

| 命令 | 用途 |
| --- | --- |
| `aegis-sdk generate <manifest> <new-dir>` | 为新 Blood 应用生成 `package.blood`、`aegis.blood`、`imports.txt`、`contract.json` |
| `aegis-sdk sync <manifest> <existing-dir>` | 策略变更后安全同步生成绑定，**不触碰手写业务 `.blood` 文件** |
| `aegis-sdk check <manifest> <module.wasm>` | 静态校验 ABI v1/v2 导入、签名与内存导出（不执行 Wasm），输出 JSON 诊断 |
| `./scripts/blood-build.sh <example>` | 构建示例（`orders` / `compute` / `commerce`） |
| `./scripts/blood-build.sh <manifest> <pkg-dir> [out.wasm]` | 构建任意单文件或多文件 Blood 应用包并校验 |
| `aegis <manifest> <wasm> <tenant> <id>` | 原生 CLI 单次受控执行（stdout 结果，stderr JSON 审计） |
| `aegis serve <manifest> <wasm> <db> <sock>` / `aegis query <sock> <id>` | 本地 Unix 套接字服务（对端 UID 鉴权 + SQLite 持久审计） |
| `aegis-builder <manifest> <wasm> <out-dir>` | 按清单白名单映射 Cargo 特性，打包 Hermit ARM64 ELF 与 `release.json` |
| `python3 scripts/hermit-boot.py [variant \| --benchmark 11]` | QEMU 启动校验单个镜像或运行 6×11 矩阵基准 |
| `python3 benchmarks/evolution_bench.py` | 运行 M6 A/B/C/D 对照基准并汇总代码量与指标 |
| `./scripts/verify-verus.sh` | 运行独立 Verus 形式化机器证明 |

---

## Hermit ARM64 裁剪与实测基准

[构建器](src/bin/aegis-builder.rs)根据清单中的能力与可选 `kernel` 开关（`allocation_stats`、`tcp_loopback`、`virtio_fs`）固定映射 Cargo 特性。**内核开关绝不向 Blood 开放新的宿主导入。**

最新实测（Linux x86_64，QEMU 8.2.2 TCG，Blood 0.0.25，Hermit `78b970a`，每种 11 轮，原始数据见 [hermit-abi-v2-linux-x86_64.json](benchmarks/hermit-abi-v2-linux-x86_64.json)；历史 macOS arm64 基线见 [hermit-sdk-v1.json](benchmarks/hermit-sdk-v1.json) 与 [hermit-arm64.json](benchmarks/hermit-arm64.json)）：

| 清单 | ELF 字节 | `.text` 字节 | 进入应用中位数（ms） | TCP / 回环 / Virtio-FS / 内存文件系统符号数 |
| --- | ---: | ---: | ---: | --- |
| [compute](examples/compute.yaml) | 3,496,824 | 1,699,980 | 18.862 | 0 / 0 / 0 / 69 |
| [orders](examples/orders.yaml) | 3,548,448 | 1,723,788 | 18.530 | 0 / 0 / 0 / 69 |
| [orders-stats](examples/orders-stats.yaml) | 3,579,840 | 1,740,760 | 21.658 | 0 / 0 / 0 / 69 |
| [orders-tcp](examples/orders-tcp.yaml) | 3,744,696 | 1,828,308 | 22.680 | 17 / 4 / 0 / 69 |
| [orders-fs](examples/orders-fs.yaml) | 3,729,088 | 1,815,984 | 22.392 | 0 / 0 / 94 / 69 |
| [orders-both](examples/orders-both.yaml) | 3,904,648 | 1,906,016 | 27.414 | 16 / 3 / 88 / 69 |
| [commerce](examples/commerce.yaml) | 3,640,696 | 1,776,556 | 17.973 | 0 / 0 / 0 / 69 |

> **裁剪与计时说明**：关闭 TCP 与 Virtio-FS 会彻底移除对应协议栈与驱动符号；固定版本 Hermit 仍保留 69 个基础内存文件系统符号。时间戳取自串口 `Jumping into application`，排除 QEMU 进程启动与早期未计时阶段，不同宿主与 QEMU 版本的毫秒数值不可直接跨机对比。

---

## 目录导航

```text
├── src/
│   ├── policy.rs          # YAML 清单解析（严格 deny_unknown_fields）
│   ├── abi.rs             # ABI v1 / v2 共享静态校验（导入、签名、线性内存导出）
│   ├── grant.rs           # 请求级授权、预算、超时、撤销与会话校验
│   ├── runtime.rs         # Wasmi 执行器、资源限制、有界内存读写与诊断
│   ├── flow.rs            # 请求级保守信息流控制、可信降级器与内存传输替身
│   ├── secret.rs          # Secret 原语（合成密钥 HMAC-SHA256、撤销清零、脱敏审计）
│   ├── network.rs         # Network 原语（受控操作目录、内存传输替身、IFC 门禁）
│   ├── storage.rs         # Storage 原语（内存 & SQLite 持久后端、原子配额与标签继承）
│   ├── identity.rs        # 单调会话映射时代校验
│   ├── delegation.rs      # F04 权限缩窄、原子预算切分与祖先撤销传播
│   ├── migration.rs       # 租户状态迁移器（标签保留、断点续传与失败回滚）
│   ├── release.rs         # release.json SHA-256 防篡改发布记录与不可变指针切换
│   ├── model.rs           # 授权核心纯参考状态机（用于有界穷举与差分测试）
│   ├── parity.rs          # 原生与 Hermit 共享多原语受控场景
│   ├── worker.rs / main.rs / service.rs / isolation.rs  # 原生隔离工作进程与本地服务
│   └── bin/               # aegis-sdk 与 aegis-builder 命令行工具
├── platform/hermit/       # Hermit ARM64 Library OS 独立镜像入口
├── examples/              # Blood 示例包（compute、orders、多文件 ABI v2 commerce）与清单
├── verification/verus/    # 独立 Verus 机器检查形式化证明目标
├── tests/                 # 49 项单元、集成、流控、原语、委托、差分与演化测试
├── benchmarks/            # Hermit 原始基准记录与 M6 演化基准脚本
├── scripts/               # 构建、冒烟、Hermit 启动与 Verus 验证脚本
└── docs/                  # 完整架构手册（00–15）与 ADR（0001–0007）
```

---

## 当前边界与尚未交付项

本项目当前定位为**已完成端到端验证的安全架构与研究基线**，而非直接开箱上线的生产系统：

- **后端范围**：Secret 目前为合成密钥实现、Network 为内存传输替身、`database` 仍为单表订单只读样例；对接真实 KMS、真实受控 HTTP/TLS 外联（含 SSRF/重定向防护）和通用多表数据库需按业务威胁模型实现对应后端 Trait。
- **Hermit 形态**：当前镜像执行内置受控场景后关机，尚未提供常驻线上请求协议、外部身份服务与远程防篡改审计。
- **形式化与演化研究**：Verus 证明覆盖单线程抽象授权/流控/委托核心，尚未涵盖多线程原子线性化点与 Wasmi/内核/编译器实现；M6 基准框架与快照已就绪，真实大模型多轮长期演化 token 统计需另行采集。
- **生产治理**：外部认证（OIDC/mTLS）、策略审批流、非对称制品签名验签与侧信道防护不在当前原型承诺范围内。
