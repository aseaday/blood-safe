# ADR 0006 · ABI v2 有界线性内存缓冲区协议

**状态**　已采纳（原生运行时、SDK、IPC 协议与 Hermit 镜像 M5 均已对齐并验证，见 [`src/abi.rs`](../../src/abi.rs)、[`src/runtime.rs`](../../src/runtime.rs)、[`src/parity.rs`](../../src/parity.rs)、[`platform/hermit/src/main.rs`](../../platform/hermit/src/main.rs) 和 [`tests/primitives.rs`](../../tests/primitives.rs)）。

**背景**　ABI v1 仅支持标量 `query(i32) -> i64` 与 `env.aegis_order_cents(i32) -> i64`，无法承载 Secret（受限操作名+消息+32 字节 MAC）、Network（目录操作名+请求/响应字节）与 Storage（逻辑键+对象载荷）。

**决定**　在保持 ABI v1 标量模块 100% 向后兼容的前提下，扩展 ABI v2 有界线性内存缓冲区协议：
- **内存导出强制校验**：凡导入任一缓冲区原语（`aegis_secret_mac`、`aegis_net_call`、`aegis_storage_get`、`aegis_storage_put`、`aegis_storage_delete`）的模块，静态校验器 [`abi::check`](../../src/abi.rs) 要求其必须导出线性内存 `memory`（否则以 `missing_memory` 拒绝）。
- **硬上限与边界安全**：所有客体传入的 `(ptr, len)` 与 `(out_ptr, out_cap)` 必须满足非负、`len <= MAX_IO_BYTES (4096)`、`checked_add(ptr, len) <= memory.len()`；输出超过 `out_cap` 时拒绝执行并 trap，绝不截断静默或越界写。
- **失败语义**：任何越权、信息流拒绝、预算耗尽、撤销、无效键或内存越界均以 Wasm trap 终止（fail-closed）；`aegis_storage_get` 仅在合法查询但对象不存在时返回 `-1`。
- **原生 IPC 扩展**：保留既有 `READ=1`、`DONE=2`、`FAILED=3` 9 字节定长帧，为新原语扩展有界变长帧（`SECRET_MAC=4`、`NET_CALL=5`、`STORAGE_GET=6`、`STORAGE_PUT=7`、`STORAGE_DELETE=8`），载荷长度同样受 `MAX_IO_BYTES` 硬限制。

**比较与代价**　相比引入通用不透明句柄表，有界线性内存拷贝实现最小、无句柄泄漏与 GC 负担，且易于在原生 IPC 与 Hermit 之间保持一致；代价是单次调用载荷受 4 KiB 上限约束且需要一次内存拷贝。大对象流式分块留待未来版本评估。

**证据与边界**　[`tests/primitives.rs`](../../tests/primitives.rs) 验证缺 `memory` 静态拒绝、错误签名拒绝、越界指针 trap 且后端零访问，以及 Secret（F01）、Network（F02）、Storage（F03）全链路正反例。当前 Network 仅接入内存传输替身、Secret 仅使用合成密钥；Hermit 打包在 M5 对齐前显式拒绝。
