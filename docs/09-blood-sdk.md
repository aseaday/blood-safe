# 09 Blood SDK 与应用开发

## 从干净工作区开始

原生 Rust 单测不需要 Blood。编译示例需要 Rust、[Blood 0.0.25](https://github.com/anomalyco/blood/releases/tag/v0.0.25)、支持 wasm32 的 C 编译器和 wasm-ld。已验证的主机为 Apple Silicon。将 blood 放在 PATH 或将对应发行包解压到 target/toolchain，使 target/toolchain/blood 与随附资源可用。可用绝对路径设置 BLOOD_CC 和 BLOOD_WASM_LD。脚本也会尝试 Rust 自带的 wasm-ld。

若系统 Clang 不支持 wasm32，可按 [README](../README.md) 使用项目本地 Zig 0.14.1。该适配只用于交叉编译，原生 blood test 仍依赖宿主工具链。不要把本机缓存路径写进提交的编译配置。

```sh
cargo build --locked
out=$(mktemp -d)
target/debug/aegis-sdk generate examples/orders.yaml "$out/sdk"
./scripts/blood-build.sh orders
target/debug/aegis-sdk check examples/orders.yaml target/orders.wasm
target/debug/aegis examples/orders.yaml target/orders.wasm alpha 42
```

成功时最后一条命令的 stdout 为 1250。以下检查应返回非零退出码，因为计算清单未授权订单读取。

```sh
target/debug/aegis-sdk check examples/compute.yaml target/orders.wasm
```

## 生成物与职责

| 文件 | 消费者 | 内容 |
|---|---|---|
| package.blood | Blood 包管理和类型检查 | 应用名、示例包版本和 FFI 符号 |
| aegis.blood | 应用代码 | 命名空间与获准的 extern service 声明 |
| imports.txt | [链接器包装脚本](../scripts/wasm-ld) | 每行一个可保留的未解析宿主符号，计算包为空 |
| contract.json | AI、测试与开发工具 | ABI 版本、应用名、入口与允许的导入 |

[生成器](../src/bin/aegis-sdk.rs)要求父目录存在且输出目录不存在。它不会覆盖工程文件。contract.json 表示允许集合，合法模块可以只使用其中一部分。check 只校验声明、类型和模块格式，不能保证预算充足、无陷阱或业务正确。不要把编译器输出或模块错误字符串当作下一个命令执行。

## 样例开发流程

1. 阅读对应清单、[订单业务文件](../examples/orders/lib.blood)和[包内指引](../examples/orders/AGENTS.md)。默认只改 lib.blood 和相关测试。
2. 改完运行 blood check 与 blood test。若工具位于本地目录，先在仓库根设置 PATH 包含 target/toolchain 的绝对路径。
3. [构建脚本](../scripts/blood-build.sh)重新生成接口，与示例中的两个快照逐字节比对，再把 lib.blood 复制到临时包编译。编译后再次校验，成功才替换 target 下的 Wasm。
4. 快照不一致时检查生成器、清单和语义差异。策略变更经授权后，只同步 package.blood、aegis.blood 两个生成文件，保留用户编写的 lib.blood。
5. 运行原生与相应平台测试。仅通过 blood test 不说明宿主实现已经运行。新增应用还要调整脚本中的名称白名单、入口场景和验证器。

## 机器可读反馈

成功报告在 stdout，错误报告在 stderr，失败退出码非零。SDK 拒绝未授权导入时包含 import.module 和 import.name。可通过 code 做分支，避免解析 message 文本。

| code | 接手者的处理 |
|---|---|
| invalid_entry | 修正 query 的导出与参数、结果类型 |
| invalid_constructor | 移除不兼容的构造器或修正为零参数、零结果函数 |
| denied_import | 对照清单，删除越权依赖或将权限需求提交给部署方 |
| invalid_signature | 对照生成声明与宿主 ABI |
| invalid_input | 检查文件路径、目录是否存在、清单、模块和工具参数 |

尚未实现通用数据类型生成、完整 mock 工程或业务应用脚手架。新增这些功能时，优先复用真实校验器与可信测试适配器，避免测试环境比生产策略宽松。
