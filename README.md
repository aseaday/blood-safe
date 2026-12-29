# Aegis (`blood-safe`)

> **内外双防的安全运行时：对内把业务代码关进“带门卫的小黑屋”，对外挡住外部攻击者——就算业务被攻破或被 AI 写偏，也别想串租户、偷密钥、打穿内网、刷爆服务或掉包代码。**

[完整架构文档](docs/README.md) · [威胁模型](docs/02-threat-model.md) · [开发交接](AGENTS.md) · [安全不变量](docs/03-security-invariants.md) · [设计决策记录（ADR）](docs/adr/README.md)

---

## 一句话讲清它在解决什么问题

平时写后端业务，往往把“业务逻辑”和“数据库连接、密钥、发 HTTP、写磁盘”混在同一个进程里。一旦**外部黑客通过漏洞打穿业务层**，或者 **AI / 开发者改代码时写偏了一行**，就可能出大事：
- 忘了加 `WHERE tenant = ?`，**A 客户看到了 B 客户的订单**；
- 攻击者利用 SSRF 或路径穿越，扫内网、`169.254.169.254` 云元数据，或把密钥、订单偷偷发出去；
- 高频刷请求、慢连接、死循环或偷偷掉包磁盘上的业务文件，直接把服务打垮。

**Aegis 的思路很简单：把“业务代码”和“危险操作”彻底拆开，再在门外加上外部防线。**

```text
  外部客户端 ──▶ [外部防线：签名鉴权 / 防重放 / 跨请求限流 / 模块防掉包]
                        │
                        ▼
  ┌───────────────────────────────────────────────────────────┐
  │  小黑屋（WebAssembly 沙箱）                                │
  │  业务代码用 Blood 写，没有文件权限、没有网络、拿不到密钥      │
  └───────────────────────────┬───────────────────────────────┘
                              │ 只留几个受控小窗口（清单里批准才开）
                              ▼
  ┌───────────────────────────────────────────────────────────┐
  │  门卫（Aegis 可信宿主，Rust 编写）                         │
  │  1. 你是谁（租户）由我定，屋里代码传不了 tenant 参数         │
  │  2. 能调哪些窗口、最多调几次、跑多久、占多少内存，看 YAML 清单│
  │  3. 屋里刚查过敏感数据，我暗中贴标签，不准再从普通窗口往外发  │
  │  4. 算签名我替你算，原始密钥绝不递进屋里；出站必过防 SSRF 校验│
  └───────────────────────────┬───────────────────────────────┘
                              ▼
      真正的数据/存储/网络（原生进程，或直接打包成极简 Hermit 系统镜像）
```

---

## 它能帮我防住什么？（内外双防）

- **业务被打穿也出不了屋（防 RCE / 越权）**：Wasm 里没有 Shell、没有 WASI、没有路径、连“租户 ID”这个参数都没有。外部黑客就算完全控制了业务代码，也串不了租户、碰不到宿主机文件。
- **防得住“读了再偷发”（信息流拦截）**：就算清单同时允许“查订单”和“调外部接口”，只要业务刚读过订单（哪怕查不到返回 `-1`），门卫就会给这次请求暗中贴上标记——想再调普通外部接口把数据带出去？门卫直接拦死（实际发出 **0 次**）。哪怕把数据先存进存储、下次换一份新代码读出来再发，标记也会跟着继承，照样拦住。
- **防 SSRF 与内网探测（[`src/defense.rs`](src/defense.rs)）**：业务不能自填 URL，只能叫清单里预定义的操作名；出站门禁强制仅允许 `https://` 与白名单域名，并封禁私网（`10/8`、`172.16/12`、`192.168/16`）、环回（`127/8`、`::1`）、云元数据（`169.254.169.254`）、IPv4-mapped IPv6（`::ffff:127.0.0.1`）和未授权重定向。
- **防洪水、防重放、防代码掉包**：内置跨请求限流与并发上限（`RateLimiter`）、常数时间 HMAC-SHA256 签名鉴权与有界防重放 Nonce（`RequestAuthenticator`）；`aegis serve` 启动时锁死模块 SHA-256（磁盘上文件被中途掉包当场拒绝），发布包 `release.json` 支持防伪造签名验签。
- **密钥绝不进业务代码**：签名/校验全由门卫在外面算好 32 字节 HMAC 递回去。代码、报错、日志里永远不会出现原始密钥。
- **Hermit 独立镜像直接裁掉攻击面**：正式目标是把应用和极简 Hermit 内核打包成独立 ARM64 镜像跑在虚拟机里——没有 Linux 用户态、不用的 TCP/文件系统驱动压根不编进镜像，不依赖也不需要 Linux `seccomp`。
- **核心规则有数学证明兜底**：除了 54 项自动化测试，授权扣费、撤销、防泄漏与委托核心逻辑还通过了 **Verus 形式化机器证明**（`11 verified, 0 errors`）。

---

## 写业务的人只需要关心什么？

业务作者用 [Blood](https://github.com/anomalyco/blood) 写代码。运维/部署方给一份 YAML 清单，运行工具就会自动生成业务能用的接口声明（`aegis.blood`）——**清单里没批的功能，连函数声明都不会生成，编也编不过，跑也跑不了。**

目前业务代码能通过“小窗口”用到 4 组能力（全程类型安全，不用写裸指针或 `Unsafe`）：

| 你想干嘛 | Blood 里怎么调 | 门卫在外面怎么管 |
| --- | --- | --- |
| **写业务入口** | `@export("query") pub fn query(arg: i32) -> i64` | 宿主调用的唯一入口 |
| **查订单金额** | `Data.cents(id)` | 自动按当前租户过滤，查不到或查别人家一律返回 `-1` |
| **用密钥算签名** | `Secret.mac(b"sign_receipt", msg, mut out)` | 只能调清单批准的操作名，在外面算好 HMAC-SHA256 写回 `out` |
| **调外部接口** | `Network.call(b"order_sync", req, mut out)` | 不能自己填 URL！只能叫清单里起好的名字，并强制过防泄漏检查 |
| **存/读/删业务对象** | `Storage.put(key, val)` / `Storage.get(key, mut out)` / `Storage.delete(key)` | 租户隔离、禁止 `../` 路径、扣减配额，且自动记住并继承数据敏感标签 |

一段真实的多文件 Blood 业务代码长这样（完整样例见 [`examples/commerce/`](examples/commerce/lib.blood)）：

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

> **担心被绑死到某种数据库？完全不会。**
> 核心运行时只认 Rust 接口（`OrderStore`、`StorageBackend`、`SecretBackend`、`NetworkBackend`、`SessionVerifier`）。仓库里自带内存版和 SQLite 版只是为了零外部服务也能跑通演示；正式接入时，换成你自己的 PostgreSQL、MySQL、Redis、S3 或 KMS，业务代码一行都不用改。

---

## 动手试试（按需选跑）

### 第一步：跑一遍全部核心测试（只要有 Rust，30 秒搞定）

核心测试使用 Rust 工具链，可独立运行。RealWorld、Ghost 和 ERP 应用、专用网关及依赖业务清单的测试已迁入独立仓库 `blood-safe-conformance`。将两个仓库放在同一父目录下，按照验证仓库的 README 运行端到端测试。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

> 如果你的环境不能建本地 Unix 套接字，可以跳过服务测试：
> `cargo test --locked --lib --bins --test runtime --test sdk --test flow --test primitives --test formal_model`

### 第二步：编译并运行 Blood 业务示例

先准备 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)（解压到 `target/toolchain/`），以及支持 `wasm32` 的 C 编译器（如 `python3 -m pip install --target target/toolchain/cc ziglang==0.14.1`）：

```sh
# 1）跑通“查订单”端到端演示（stdout 输出金额，stderr 输出 JSON 审计日志）
./scripts/smoke.sh
target/debug/aegis examples/orders.yaml target/orders.wasm alpha 42
# -> 1250

# 2）编译“纯计算”和“多文件全能力 commerce”两个 Blood 包
./scripts/blood-build.sh compute
./scripts/blood-build.sh commerce

# 3）试试越权拦截：拿“纯计算清单”去校验“要读订单的模块”，会报错并给出 denied_import
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

如果清单改了，想更新业务包里的生成文件又不覆盖手写业务代码，跑这一条：

```sh
target/debug/aegis-sdk sync examples/orders.yaml path/to/your/blood-pkg
```

### 第三步：体验带进程隔离与持久审计的本地服务

需要 `sqlite3` 与 Unix 套接字：

```sh
./scripts/service-smoke.sh
```

它会自动建库、把你当前的操作系统用户绑定到 `alpha` 租户、开启工作进程隔离，跑两次查询并打印 SQLite 审计表（审计写不进去，结果绝不返回）。

### 第四步（进阶）：打包成独立极简操作系统镜像（Hermit + QEMU）

Aegis 还能把你的 Blood 模块和极简 Rust 内核（Hermit）直接打包成一个单独的 ARM64 镜像文件，连 Linux 都不需要，直接跑在虚拟机里。而且**清单里不需要的内核组件（比如 TCP 协议栈、Virtio-FS）根本不会编进镜像**。

```sh
rustup toolchain install nightly-2026-12-26 --profile minimal --component rust-src,llvm-tools

# 构建并跑完 6 种内核组合 × 11 轮启动基准：
./scripts/hermit.sh

# 单独打包并启动 Blood 多文件全能力镜像（Data + Secret + Network + Storage）：
./scripts/blood-build.sh commerce
target/debug/aegis-builder examples/commerce.yaml target/commerce.wasm target/hermit/commerce
python3 scripts/hermit-boot.py commerce
```

### 第五步（进阶）：跑一遍 Verus 数学证明

验证核心授权、扣费、撤销、防泄漏和权限委托规则的机器检查证明（独立于普通编译）：

```sh
./scripts/verify-verus.sh
# verification results:: 11 verified, 0 errors
```

---

## Hermit 镜像大小与启动实测参考

以下是在 Linux x86_64（QEMU 8.2.2 TCG、Blood 0.0.25、Hermit `78b970a`）上每种镜像启动 11 轮的中位数实测（原始数据：[hermit-abi-v2-linux-x86_64.json](benchmarks/hermit-abi-v2-linux-x86_64.json)；早期 macOS arm64 基线见 [hermit-sdk-v1.json](benchmarks/hermit-sdk-v1.json) 和 [hermit-arm64.json](benchmarks/hermit-arm64.json)）：

| 镜像变体 | 镜像总大小（字节） | 代码段 `.text` | 进入应用中位数（ms） | TCP / 回环 / Virtio-FS / 内存FS 符号数 |
| --- | ---: | ---: | ---: | --- |
| [compute](examples/compute.yaml)（纯计算） | 3,496,824 | 1,699,980 | 18.862 | 0 / 0 / 0 / 69 |
| [orders](examples/orders.yaml)（只查订单） | 3,548,448 | 1,723,788 | 18.530 | 0 / 0 / 0 / 69 |
| [orders-stats](examples/orders-stats.yaml)（+分配统计） | 3,579,840 | 1,740,760 | 21.658 | 0 / 0 / 0 / 69 |
| [orders-tcp](examples/orders-tcp.yaml)（+TCP 协议栈） | 3,744,696 | 1,828,308 | 22.680 | 17 / 4 / 0 / 69 |
| [orders-fs](examples/orders-fs.yaml)（+Virtio-FS） | 3,729,088 | 1,815,984 | 22.392 | 0 / 0 / 94 / 69 |
| [orders-both](examples/orders-both.yaml)（+TCP & FS） | 3,904,648 | 1,906,016 | 27.414 | 16 / 3 / 88 / 69 |
| [commerce](examples/commerce.yaml)（全能力 Blood） | 3,640,696 | 1,776,556 | 17.973 | 0 / 0 / 0 / 69 |

> **说明**：即使勾选了 `tcp_loopback` 或 `virtio_fs` 内核开关，也**绝不会**给 Blood 业务代码多开放任何网络或文件接口；不同电脑和 QEMU 版本的启动毫秒数不能直接横向比较。

---

## 仓库目录速览

- **`src/`**：可信核心实现——策略解析（`policy.rs`）、接口检查（`abi.rs`）、授权与预算（`grant.rs`）、沙箱执行（`runtime.rs`）、防泄漏信息流（`flow.rs`）、外部抗攻击防线（`defense.rs`）、四类原语与高级能力（`secret.rs` / `network.rs` / `storage.rs` / `identity.rs` / `delegation.rs` / `migration.rs` / `release.rs` / `model.rs`）、原生隔离服务（`main.rs` / `worker.rs` / `service.rs`）以及工具链（`src/bin/aegis-sdk.rs`、`src/bin/aegis-builder.rs`）。
- **`examples/`**：开箱可跑的 Blood 示例（`compute`、`orders`、多文件全能力 `commerce`）与 YAML 清单。
- **`platform/hermit/`**：Hermit ARM64 独立内核镜像入口。
- **`verification/verus/`**：独立的 Verus 机器证明源码。
- **`tests/` & `benchmarks/` & `scripts/`**：54 项安全与功能回归测试、基准数据与构建脚本。
- **`docs/`**：完整的 16 篇架构与安全设计手册，以及 7 篇架构决策记录（ADR）。

---

## 说在前面：目前还没做的部分

Aegis 目前是**跑通全链路的安全架构与研究基线**，还不是拿来直接上生产的成品：

- **外部系统对接**：目前密钥用的是合成密钥、网络用的是内存替身、`database` 还是订单单表只读样例；要接真实 KMS、真实受控外网（含防 SSRF 与重定向检查）或通用多表数据库，需要按自己的基础设施实现对应后端 Trait。
- **Hermit 线上服务**：目前镜像启动跑完内置验证就关机，还没做常驻监听请求的线上协议与远程审计出口。
- **生产配套与后续研究**：外部统一登录（OIDC/mTLS）、策略双人审批、非对称代码签名、侧信道防护、多线程并发线性化 Verus 证明，以及真实大模型多轮改写的长期实验数据，均留待后续阶段。
