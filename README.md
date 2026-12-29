<p align="center"><img src="docs/aegis.png" width="112" alt="Aegis"></p>
<h1 align="center">Aegis</h1>
<p align="center">简体中文 · <a href="README.en.md">English</a> · <a href="docs/README.md">技术文档</a></p>

**Aegis 是面向 [Blood](https://github.com/anomalyco/blood) 应用的安全运行时。** 它在业务代码之外限制程序能读哪些数据、能把数据发到哪里，以及能用多少内存和计算资源。

街角的面包店和隔壁的花店用同一套收银系统。面包店老板打开今天的报表，发现隔壁卖花的钱也算进来了。

查账时只按日期筛选，忘了选店，就会出这种错。用 Aegis 做这张报表，程序只需传日期。Aegis 根据登录账号认出是哪家店，只把这家店的销售记录交给报表程序。

AI 助手可以把整段报表代码重写一遍，选店的规则仍然有效。上线后，即使有人借助 AI 攻破了报表程序，也没法通过这个接口查别家店的账。

## Blood 的增量检查

Blood 会复用上一次的检查结果，跳过不受改动影响的测试。[Blood 团队给过一个例子](https://github.com/anomalyco/blood#readme)，他们在 360 万行代码中改了编译器函数的一行，增量检查用了约 **0.2 秒**。完整构建还要算上编译和链接的时间。

Aegis 的[构建脚本](scripts/blood-build.sh)会根据一份 YAML 清单生成 Blood 接口，再把业务代码编译成 WebAssembly（Wasm）模块。模块在沙箱里运行。每次它要读数据、用密钥签名或调用外部服务，沙箱外的 Rust 程序都会检查这次操作是否允许。

## 跑一个例子

下面用两家店的订单试一下。面包店（`alpha`）和花店（`beta`）都有 42 号订单，只有花店有 99 号订单。[查询函数](examples/orders/lib.blood)只接收订单号。

```blood
@export("query")
pub fn query(id: i32) -> i64 needs { Data } {
    if valid_id(id) { Data.cents(id) } else { -1 }
}
```

这里的 `needs { Data }` 表示函数要读数据。具体能读什么，由部署时的[清单](examples/orders.yaml)决定。这个例子只允许读取当前店铺的订单，每次请求最多调用一次宿主接口。

### 只装了 Rust 也能试

在 Linux 或 macOS 上安装[稳定版 Rust](https://rustup.rs/)，然后在仓库根目录运行以下命令。

```sh
cargo test --locked --test runtime tenant_is_bound_by_host
```

[这个测试](tests/runtime.rs)用一组更小的数据，故意把查询改成只查花店的 2 号订单。花店查到 33 分，面包店得到 `-1`。看到 `tenant_is_bound_by_host ... ok` 就说明两项结果都符合预期。

### 编译并运行 Blood 示例

把 [Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25) 加入 `PATH`，或解压到 `target/toolchain/`，确保能执行 `target/toolchain/blood`。还需要支持 wasm32 的 C 编译器。下面第一条命令把 Zig 装到脚本能找到的目录。

```sh
python3 -m pip install --target target/toolchain/cc ziglang==0.14.1
./scripts/smoke.sh
```

[脚本](scripts/smoke.sh)会用两家店的身份各查两次。金额以分为单位。审计日志会另外写到标准错误流。

```text
alpha order 42 -> 1250
beta order 42 -> 9800
alpha order 99 -> -1
beta order 99 -> 700
```

注意最后两行。对面包店来说，别人的订单和不存在的订单得到的结果一样。

### 换一份清单

再用[只允许计算的清单](examples/compute.yaml)检查刚才的模块。

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

**这条命令应该失败。** 模块需要查询订单，新清单没有开放这个接口。即使跳过这一步，Aegis 加载模块时也会重新检查。

## 数据外发

面包店的 42 号订单是 12 元 5 角。[这条测试](tests/flow.rs)让程序查出金额，再把它发到一个只允许接收公开数据的接口。

程序发的只有 `1250` 这个数字，连订单号都没带。Aegis 知道这次请求读过订单，照样拦下了这条消息。测试最后确认，接收方一条消息也没收到。

## 形式化验证

Aegis 把查询次数记在请求上。同一次请求中，前一个模块用掉了唯一一次查询机会，换个模块也不能再查。

仓库用 [Verus](verification/verus/grant_core.rs) 给核心规则建立了数学模型，并写出了以下性质的证明。

- 换模块时，所属租户、剩余额度、到期时间和敏感标记保持不变。
- 把额度分给子任务后，两边的额度加起来仍等于原来的总数。
- 授权撤销或过期后，不能继续读取数据或交付结果。
- 请求一旦带上订单敏感标记，普通公共出口就会拒绝发送。

[差分测试](tests/formal_model.rs)让参考模型和实际实现执行相同的操作，再比较结果。证明只覆盖模型中的规则。配置写得太宽、业务算错金额，或宿主本身被攻破，都超出了这些证明的范围。

## 项目现状

Aegis 目前是研究原型。示例用测试密钥和模拟网络。命令行演示允许手动指定店铺，[本地服务](scripts/service-smoke.sh)则根据操作系统用户确定身份，把审计记录写入 SQLite。接入真实密钥和外部服务前，请先阅读[威胁模型](docs/02-threat-model.md)。

- 写自己的应用可以从 [Blood SDK](docs/09-blood-sdk.md)、[清单说明](docs/05-manifest-spec.md)和 [commerce 示例](examples/commerce/)开始。
- 研究运行时可以看[架构设计](docs/01-architecture.md)、[安全规则与证据](docs/03-security-invariants.md)和 [Hermit 镜像基准](docs/14-benchmarks.md)。
- 想复核证明，可以查看[验证脚本](scripts/verify-verus.sh)。普通 Rust 测试不会运行 Verus。

## 参与开发

修改安全规则时，请附上一个允许操作的例子和一个拒绝操作的例子。检查宿主到底读了什么、发了什么。完整测试需要本地 Unix 套接字。

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

RealWorld、Ghost 和 ERP 的端到端测试在独立仓库 `blood-safe-conformance` 中。把两个仓库放在同一父目录下，按该仓库的 README 运行。
