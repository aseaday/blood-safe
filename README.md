<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center">简体中文 · <a href="README.en.md">English</a> · <a href="#快速开始">快速开始</a> · <a href="docs/README.md">文档</a> · <a href="docs/02-threat-model.md">威胁模型</a></p>

**Aegis 是一套基于 [Blood](https://github.com/anomalyco/blood) 的安全编程语言子集、SDK 和运行时。**

当开发者或 AI 重写订单查询时，谁来保证一家店只能看到自己的订单？Aegis 把这条规则放在业务代码之外。开发者用 Blood 表达业务逻辑，SDK 按部署清单生成接口，运行时根据请求身份执行访问控制。

## 快速开始

下面用同一笔订单演示这三层如何配合。只需在 Linux 或 macOS 上安装[最新稳定版 Rust](https://rustup.rs/)，就能生成 SDK 并运行示例。从源码构建的可选步骤会用到 Blood 编译器。

```sh
git clone https://github.com/aseaday/blood-safe.git
cd blood-safe
cargo build --locked --bins --example compile_wat
```

### 1. 语言子集 · 用 Blood 写查询

[订单示例](examples/orders/lib.blood)把本地计算和数据访问分开。`valid_id` 只判断订单号是否为正数，`query` 用 `needs { Data }` 声明它还需要访问数据。

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}

priv fn valid_id(id: i32) -> bool {
    id > 0
}
```

业务代码只把订单号传给 `Data.cents`。即使给函数加上更多 `needs` 声明，也不会增加部署权限。

### 2. SDK · 从清单生成接口

[订单清单](examples/orders.yaml)允许读取当前租户的订单，并将每次请求的宿主调用次数限制为一次。运行生成器，查看这份清单给业务代码开放了什么。

```sh
out=$(mktemp -d)
target/debug/aegis-sdk generate examples/orders.yaml "$out/orders"
cat "$out/orders/aegis.blood"
```

```blood
namespace orders

extern service Data {
    fn cents(id: i32) -> i64 = "aegis_order_cents";
}
```

生成的 `aegis.blood` 把 Blood 函数映射到宿主接口。随附的 `contract.json` 记录入口、函数签名和所需权限 `orders.read`，方便构建工具和 AI 编程助手读取。

### 3. 运行时 · 用两个租户查同一笔订单

为了省去安装 Blood 的步骤，这里将[手写的 WebAssembly 文本模块](examples/orders.wat)编译成 Wasm。它直接调用同一个订单接口，跳过了 Blood 示例中的订单号校验。运行时仍会检查模块导入，并在查询时绑定租户。

```sh
target/debug/examples/compile_wat examples/orders.wat target/demo-orders.wasm
target/debug/aegis examples/orders.yaml target/demo-orders.wasm alpha 99
target/debug/aegis examples/orders.yaml target/demo-orders.wasm beta 99
```

只有 `beta` 有 99 号订单。第一条命令输出 `-1`（查无此单），第二条输出 `700`（金额，单位为分）。审计事件写入标准错误流。这里用命令行参数模拟租户，[本地服务](scripts/service-smoke.sh)则根据操作系统用户确定身份。

**再试一次拒绝路径。** 用[仅允许计算的清单](examples/compute.yaml)检查同一个模块。

```sh
target/debug/aegis-sdk check examples/compute.yaml target/demo-orders.wasm
```

预期退出码为 `1`，错误码为 `denied_import`。清单没有授权 `env.aegis_order_cents`。即使跳过 SDK 检查，运行时仍会在加载时校验导入。

<details>
<summary>从 Blood 源码构建并运行示例</summary>

将 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) 加入 `PATH` 或安装到 `target/toolchain/blood`。下面用 Zig 提供支持 wasm32 的 C 编译器。脚本会查找 `wasm-ld`，也可以通过 `BLOOD_WASM_LD` 指定其绝对路径。

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

</details>

## 从订单查询到 CMS 和 ERP

业务代码可以组合多种接口。比如，CMS 编辑可以读取草稿，也可以发布文章。哪些字段可以出现在公开文章中，仍由宿主按清单判断。

| 场景 | 宿主执行的规则 | 验证 |
| --- | --- | --- |
| HTTP 请求 | 进入 Wasm 前检查路由、请求大小和角色 | [网关](tests/http_gateway.rs) · [角色与字段权限](tests/rbac_projection.rs) |
| CMS 发布 | 由宿主从草稿中提取获准公开的字段，保留内部备注的私密性 | [公开规则](docs/adr/0012-controlled-declassification-primitive.md) · [测试](tests/declassification.rs) |
| ERP 库存 | 在同一事务内更新库存并追加流水，任一步失败则整批回滚 | [事务设计](docs/adr/0014-declarative-atomic-data-transactions.md) · [并发测试](tests/data_transactions.rs) |
| 数据外发 | 请求读取订单后，即使只发送金额，也不能发往仅允许公开数据的出口 | [信息流测试](tests/flow.rs) |
| 资源限制 | 按策略限制 Wasm 指令预算、线性内存和宿主调用次数 | [运行时测试](tests/runtime.rs) |

[ABI 定义](src/abi.rs)列出了原生运行时的 24 个宿主接口。应用只能使用清单授权且当前构建支持的部分。编写应用可从 [Blood SDK](docs/09-blood-sdk.md)、[清单规范](docs/05-manifest-spec.md)和 [commerce 示例](examples/commerce/)开始。

## 安全边界

目前，语言子集主要通过 Blood 的 `needs` 声明、SDK 生成的接口和允许导入的 Wasm 函数来界定。仓库尚未提供覆盖所有 Blood 语法的独立子集检查器。[构建脚本](scripts/blood-build.sh)会检查编译产物，[运行时](src/runtime.rs)仍将整个模块视为不可信代码。

**Aegis 目前是研究原型。** 示例使用测试密钥和模拟网络。上述能力以原生运行时为准，Hermit 构建器暂不支持 [ABI v3 HTTP 网关](docs/adr/0008-abi-v3-http-gateway.md)和通用数据接口。

[Verus 模型](verification/verus/grant_core.rs)证明了部分授权规则，包括委托时的额度守恒、撤销后的访问限制，以及更换模块时保留敏感标记。[差分测试](tests/formal_model.rs)比较参考模型与实际实现。证明范围不包括整个宿主、部署配置或业务逻辑的正确性。

进一步阅读 [系统架构](docs/01-architecture.md) · [安全不变量与证据](docs/03-security-invariants.md) · [验证脚本](scripts/verify-verus.sh) · [基准测试](docs/14-benchmarks.md)

## 参与开发

修改安全规则时，请附上一个允许操作的例子和一个拒绝操作的例子。检查宿主到底读了什么、发了什么。完整测试需要本地 Unix 套接字。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

RealWorld、Ghost 和 ERP 的端到端测试在独立仓库 `blood-safe-conformance` 中。把两个仓库放在同一父目录下，按该仓库的 README 运行。
