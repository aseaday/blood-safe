# 11 Aegis Builder 构建契约

## 首次准备

从根目录运行下列命令。另需 [Blood 工具链](09-blood-sdk.md)、Python 3、qemu-system-aarch64、git、curl 和 shasum。首次执行需要网络访问。

```sh
rustup toolchain install nightly-2026-12-26 --profile minimal --component rust-src,llvm-tools
./scripts/hermit.sh
```

[脚本](../scripts/hermit.sh)获取 Hermit 提交 `78b970a3856e4d1cc97f1dc89f66ea33e270e5ca`，检查目标提交和已跟踪文件差异，取 v0.5.8 ARM64 ELF 引导器并核对脚本内 SHA-256。内核路径为 target/hermit/kernel，独立 Cargo 项目通过 path 依赖使用其 crates/hermit。不要误用 crates.io 上的同名占位包。新工作区先准备这些输入，单独执行 Builder 不会替你获取内核。

## 从策略到 ELF

1. [原生构建器](../src/bin/aegis-builder.rs)读取有大小上限的 YAML 与 Wasm。拒绝 isolate=true，因为 Hermit 无法提供原生进程契约。
2. 用共享校验器验证导入和导出。不会执行客体 start。按已解析的权限和内核开关生成特性列表，禁止任意透传。
3. 取得根 target/aegis-builder.lock 文件锁，防止多个 Builder 使用同一个 Cargo 产物路径时互相覆盖。将输入复制进输出目录的 .building 暂存区。
4. 将快照路径作为 AEGIS_MANIFEST 与 AEGIS_WASM 传给目标包。以固定 nightly、独立锁文件、release、panic abort、禁用默认特性、构建目标标准库的方式交叉编译。Rust 的 include_str! 和 include_bytes! 将输入嵌入镜像。
5. 将编译结果复制到暂存区。生成计划并依次重命名四个文件。编译失败会保留旧成功产物，发布过程中断仍可能遇到混合版本。不能靠旧目录存在判断本次成功。
6. 通过[验证器](../scripts/hermit-boot.py)运行 QEMU，核对串口和宿主侧观测。普通构建不会自动启动虚拟机。

| 输入判断 | 选择结果 |
|---|---|
| reads_orders 为真 | orders → aegis/orders |
| kernel.allocation_stats 为真 | allocation-stats → hermit/alloc-stats |
| kernel.tcp_loopback 为真 | tcp-loopback → hermit/tcp |
| kernel.virtio_fs 为真 | virtio-fs → hermit/virtio-fs |

## 产物、锁与复现

每个变体在 target/hermit 下有独立目录。manifest.yaml 与 module.wasm 是输入快照，aegis.elf 为目标文件，plan.json 含应用名、特性和字节数。serial.log 由启动验证写入，表示最近一次启动输出。目标包共享的 release 目录可能是其他变体最后一次构建的结果，启动时使用变体目录的 ELF。

```sh
target/debug/aegis-builder examples/orders.yaml target/orders.wasm target/hermit/orders
python3 scripts/hermit-boot.py orders
python3 scripts/hermit-boot.py --benchmark 11
```

最后一条需要所有六组产物。改变组件矩阵时，同步检查脚本的变体列表、Cargo 特性映射、入口断言、Python 验证器的独立预期、符号规则和文档。验证器不应从待测计划直接推导全部期望值。

## 发布设计，尚未实现

应将策略、模块、工具链、依赖锁文件、内核提交、构建参数与 ELF 摘要绑定为一份可核验的发布记录。使用不可变版本目录，完成验收后切换当前部署指针。回滚时检查数据兼容与当下授权，避免恢复已撤销权限。当前的文件锁、提交检查和引导器摘要不能代替这条发布链。
