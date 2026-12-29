<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center"><strong>A security runtime for AI-generated software.</strong></p>
<p align="center">Code changes. Security invariants remain.</p>
<p align="center"><a href="README.md">English</a> · 简体中文 · <a href="docs/README.md">技术文档</a></p>

**让 AI 自由编写业务代码，而不让业务代码决定自己的安全边界。**

AI 正在改变软件的生产方式。业务代码可以被快速生成、修改和组合，但软件安全仍然依赖这些代码正确执行权限检查、数据隔离和资源管理。

Aegis 探索另一种方式：将业务代码视为不可信组件，将关键资源的访问控制、信息流和资源约束交给独立的可信运行时。即使业务代码存在漏洞，也不能仅凭修改代码扩大宿主授予的权限。

Aegis 的核心设计是 **Kernel as a Library（内核即库）**。构建独立镜像时，Aegis 将 [Hermit 内核](docs/10-library-os.md)作为库与运行时静态链接，按应用需求选配内核组件。比如，纯计算应用可以在构建时省去 TCP 协议栈和 Virtio-FS 驱动，从源头缩小操作系统的攻击面。

在镜像内部，[Blood](https://github.com/anomalyco/blood) 编写的业务代码运行在 WebAssembly（Wasm）沙箱中。Rust 宿主按请求检查权限。即使镜像包含网络协议栈，业务模块也必须获得授权才能调用网络接口。

## 为什么需要 Aegis？

街角的面包店和隔壁的花店用同一套收银系统。面包店老板打开今天的报表，发现隔壁卖花的钱也算进来了。

查账时只按日期筛选，忘了选店，就会出这种错。用 Aegis 做这张报表，程序只需传日期。可信宿主根据请求身份确定所属店铺，只把这家店的销售记录交给报表程序。

AI 助手可以把整段报表代码重写一遍，选店的规则仍然有效。即使报表程序被攻击者控制，也不能通过这个受控接口查询别家店的账。

```mermaid
flowchart TB
    subgraph T[传统应用]
        A[AI 生成代码] --> B[业务逻辑与权限检查]
        B --> C[数据库 / 网络 / 密钥]
    end
    subgraph S[Aegis 应用]
        D[AI 生成代码] --> E[不可信 Wasm 模块]
        E --> F[可信 Aegis Runtime]
        F --> G[数据库 / 网络 / 密钥]
    end
    classDef trusted fill:#d1fae5,stroke:#059669,color:#064e3b
    classDef risk fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class F trusted
    class B risk
```

Aegis 不试图消除所有业务漏洞，而是限制漏洞能够造成的后果。

## 为什么选择 Blood？

Blood 的增量检查机制适合 AI 高频修改代码的开发方式。它复用已有检查结果，跳过不受改动影响的测试。[Blood 团队给过一个例子](https://github.com/anomalyco/blood#readme)：在 360 万行代码中修改编译器函数的一行，增量检查约需 **0.2 秒**。这不是完整编译和链接的耗时，也不是 Aegis 的性能基准。

Blood 的 `needs` 声明也为表达函数对外部能力的依赖提供了语言层接口。Aegis 根据 YAML 清单生成相应接口，并在运行时独立检查实际操作。

Blood 缩短代码修改后的反馈周期；Aegis 约束代码运行时能够产生的外部影响。

```mermaid
flowchart TB
    AI[AI Coding Agent] --> B[Blood 业务代码]
    B --> C[增量检查与编译]
    M[YAML 安全清单] --> C
    P[平台配置] --> K[按需选配 Hermit 内核组件]
    subgraph H[Aegis 独立镜像]
        W[Wasm 业务模块] --> R[Aegis 运行时]
        R --- L[静态链接的 Hermit 内核]
    end
    C --> W
    K --> L
    M --> R
    I[可信请求身份] --> R
    classDef trusted fill:#d1fae5,stroke:#059669,color:#064e3b
    classDef dev fill:#dbeafe,stroke:#2563eb,color:#1e3a8a
    class R,I,L trusted
    class B,C dev
```

## 核心设计

- **按需构建内核**：[构建配置](platform/hermit/Cargo.toml)关闭 Hermit 默认特性，显式启用加载器和所选组件。
- **默认不可信**：业务代码在 Wasm 沙箱中执行，关键资源通过受控宿主接口访问。
- **能力安全**：清单限制模块可使用的宿主能力，加载和调用时实施检查。
- **请求级授权**：租户身份、剩余额度、有效期和敏感状态随请求延续。
- **信息流控制**：合法读取敏感数据不意味着可以将其发送到公共出口。
- **资源约束**：限制内存、计算资源及宿主调用次数。
- **形式化验证**：使用 Verus 证明核心授权模型中的安全性质，并通过差分测试检查实现与模型的一致性。

### 代码可以替换，授权不能借此扩大

```mermaid
flowchart LR
    A[请求 Grant: 1 次查询] --> B[模块 A: 消耗 1 次]
    B --> C[模块 B: 剩余 0 次]
    C --> D[再次查询: 拒绝]
    classDef deny fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class D deny
```

## 跑一个例子

面包店（`alpha`）和花店（`beta`）都有 42 号订单，只有花店有 99 号订单。[查询函数](examples/orders/lib.blood)只接收订单号。

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

`needs { Data }` 表达函数对数据能力的依赖。具体能读什么，由部署时的[清单](examples/orders.yaml)和宿主授权决定。这个例子只允许读取当前店铺的订单，每次请求最多调用一次宿主接口。

### 只装了 Rust 也能试

在 Linux 或 macOS 上安装[稳定版 Rust](https://rustup.rs/)，然后在仓库根目录运行：

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

[测试](tests/runtime.rs)故意查询花店的 2 号订单。花店查到 33 分，面包店得到 `-1`。

### 编译并运行 Blood 示例

将 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) 加入 `PATH`，或解压到 `target/toolchain/`，确保能执行 `target/toolchain/blood`。还需要支持 wasm32 的 C 编译器。

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

[脚本](scripts/smoke.sh)的预期输出如下，金额以分为单位，审计日志写入标准错误流。

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

对面包店而言，别人的订单和不存在的订单在此接口中返回相同结果。

### 换一份清单

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**这条命令应该失败。** [只允许计算的清单](examples/compute.yaml)没有开放订单查询接口。即使跳过这一步，Aegis 加载模块时也会重新检查。

## 数据外发控制

面包店的 42 号订单金额为 1250 分。[测试](tests/flow.rs)让程序读取金额，再尝试将其发送到只允许接收公开数据的接口。

```mermaid
flowchart LR
    D[敏感订单数据] --> W[业务模块]
    W -->|1250| R[宿主出口检查]
    R --> X[拒绝公共出口]
    classDef deny fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    class X deny
```

即使程序只发送一个数字，Aegis 也会根据请求的敏感标记拒绝发送。测试确认接收方没有收到消息。

当前采用请求级敏感标记，而不是逐值信息流追踪，因此也可能拒绝与敏感数据无关的输出。

## 形式化验证

仓库使用 [Verus](verification/verus/grant_core.rs) 建立核心授权规则的数学模型，并证明以下性质：

- 换模块时，所属租户、剩余额度、到期时间和敏感标记保持不变。
- 把额度分给子任务后，两边的额度加起来仍等于原来的总数。
- 授权撤销或过期后，不能继续读取数据或交付结果。
- 请求一旦带上订单敏感标记，普通公共出口就会拒绝发送。

[差分测试](tests/formal_model.rs)让参考模型与实际实现执行相同操作，再比较结果。模型证明不等于整个运行时的实现级证明。

## 安全边界

| 风险 | Aegis 的设计目标 |
| --- | --- |
| 跨租户越权读取 | 由宿主绑定租户身份 |
| 未授权资源访问 | 通过清单与宿主检查限制 |
| 敏感数据直接外发 | 通过受控出口与敏感标记限制 |
| 模块替换重置额度 | 请求级额度持续继承 |
| 子任务扩大额度 | 额度分配遵守核心模型规则 |
| 资源耗尽 | 通过资源限制降低影响 |
| 合法权限内的恶意操作 | 不保证防御 |
| 错误配置、宿主漏洞、侧信道 | 不保证防御 |

这些约束依赖可信宿主、正确配置和关键资源访问路径的完整受控。Aegis 不保证业务计算正确，也不保证消除所有攻击。

## 项目现状

Aegis 目前是研究原型。示例使用测试密钥和模拟网络。命令行演示允许手动指定店铺，[本地服务](scripts/service-smoke.sh)根据操作系统用户确定身份，并将审计记录写入 SQLite。接入真实密钥和外部服务前，请阅读[威胁模型](docs/02-threat-model.md)。

- 应用开发：[Blood SDK](docs/09-blood-sdk.md)、[清单说明](docs/05-manifest-spec.md)、[commerce 示例](examples/commerce/)。
- 运行时研究：[架构设计](docs/01-architecture.md)、[安全规则与证据](docs/03-security-invariants.md)、[Hermit 镜像基准](docs/14-benchmarks.md)。
- 证明复核：[验证脚本](scripts/verify-verus.sh)。普通 Rust 测试不会运行 Verus。

## 参与开发

修改安全规则时，请附上允许操作和拒绝操作的例子，并检查宿主实际读了什么、发了什么。完整测试需要本地 Unix 套接字。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

---

**Code changes. Security invariants remain.**
