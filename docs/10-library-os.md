# 10 Hermit 作为应用的 Library OS

## 已验证的结构

```text
QEMU virt / AArch64
  └─ Hermit Loader（单独的 ELF）
       └─ aegis.elf
            ├─ 静态链接的 Hermit 内核和选定组件
            ├─ Rust 标准库、Aegis、Wasmi
            ├─ 可信测试入口与内存样例
            └─ 嵌入的 Manifest 和 Blood 编译所得 Wasm
```

[目标包](../platform/hermit/Cargo.toml)使用 aarch64-unknown-hermit，关闭 Hermit 默认特性并启用 loader。内核作为库参与最终链接。启动后[可信入口](../platform/hermit/src/main.rs)解析嵌入清单，核对编译特性，按场景建立 Grant 并执行模块。业务程序只能通过 Wasmi 链接的函数请求资源。

虚拟机边界隔离整个镜像与外部环境。镜像内的可信代码与内核不依赖原生父子进程做隔离，因此 Wasmi、受控导入与资源检查仍不可省略。测试机外层 30 秒超时由宿主 Python 脚本执行，不能当作 Hermit 已实现逐请求抢占。

## 特性与实测范围

| Aegis 选项 | Hermit 实际增加的特性 | 当前实测 |
|---|---|---|
| 无附加选项 | 基础 hermit-entry、loader | 计算与订单均启动 |
| allocation-stats | alloc-stats | 检查统计任务的启动日志 |
| tcp-loopback | net、smoltcp、tcp | 检查 TCP 与回环驱动符号，QEMU 无外部网卡 |
| virtio-fs | virtio、virtio-fs | 检查共享文件系统驱动符号，未提供宿主共享目录 |

orders 是 Aegis 自身的 Cargo 特性，与内核特性分开。计算镜像关闭此特性。加入 virtio-fs 不会注册 Wasm 文件接口，加入 tcp-loopback 也不会注册网络接口。

基础镜像仍有 hermit::fs::mem 符号，固定版本的内核默认初始化基础文件系统。已验证可移除的是选定的协议栈和驱动。若研究目标转为完全移除内存文件系统，需要单独评估运行库、文件描述符与启动代码依赖，记录维护上游分支的成本。

## 目标平台尚缺的部分

当前产物是可启动的实验 ELF，依赖分离的引导器。没有线上请求入口、真实用户认证、持久租户数据、外部审计服务、生产镜像签名、密钥供应或运行中更新。更换嵌入模块需要重新链接。原生服务中的 SQLite、Unix 套接字与工作进程不能直接搬进 Hermit。

建议下一次平台扩展先定义受限请求协议和可信上下文来源，使用内存测试适配器复现正常、拒绝、重放、过期与重启行为。之后再选择外部传输设备。若没有可信身份提供者，只能将其称为模拟输入。

## 故障定位

- 缺少 _start 或异常小的 ELF，检查 hermit/loader 特性、目标架构和链接日志。编译退出成功不足以证明可启动。
- 看不到 AEGIS BOOT，先检查引导器、装载地址、CPU 类型和内核启动日志。
- 有 BOOT 但没有 PASS，核对嵌入的模块、授权、额度和测试入口。不要通过删除拒绝断言让验证器通过。
- 同一镜像可复测而重新构建失败时，检查[构建顺序和缓存](11-builder.md)。
