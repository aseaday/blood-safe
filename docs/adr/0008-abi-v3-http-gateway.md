# ADR 0008 · ABI v3 结构化请求/响应入口（受控 HTTP 网关）

**状态**　已采纳（原生运行时、SDK 与 HTTP 网关测试已落地；Hermit 镜像构建器显式拒绝，留待后续网络与身份对齐后再开放）。

**背景**　ABI v1/v2 的唯一客体入口为 `query(i32) -> i64`，且线性内存单次缓冲固定为 `MAX_IO_BYTES (4096)`。在复刻真实开源 CMS / ERP 业务（如 RealWorld Conduit、Ghost、InvenTree、Crater）时，业务模块需要处理结构化 HTTP 请求（方法、路径、查询串、JSON 请求体）并返回状态码与结构化响应体，而不能把原始 TCP socket、WASI 或原始认证头直接交给不可信 Wasm。

**决定**　在保持 ABI v1/v2 100% 向后兼容的前提下，引入可选能力 `capabilities.http` 与 ABI v3：

1. **Manifest 路由白名单与体积上界**
   - `capabilities.http` 必须声明至少一条显式路由（`method` ∈ `{GET, POST, PUT, DELETE, PATCH}`，`path` 支持静态段与 `{param}` 单段参数占位符），以及 `max_request_bytes` / `max_response_bytes`（上限 `MAX_HTTP_IO_BYTES = 65536`）。
   - 不在白名单内的请求或超长请求体由可信宿主在进入 Wasm **之前**直接拒绝，不实例化模块、不消耗 fuel 与 `host_calls`。

2. **Pull/Push 线性内存契约（零客体分配器攻击面）**
   - 声明 `capabilities.http` 时 `abi::version(policy) == 3`，入口固定为 `handle() -> i32`，并强制导出线性内存 `memory`（缺省以 `missing_memory` 静态拒绝）。
   - 不要求不可信 Wasm 导出 `alloc/free`，避免客体返回恶意指针或在分配器内耗尽资源；改由客体传入自管线性内存缓冲区，通过 5 个受限宿主导入读写：
     - `env.aegis_http_method(out_ptr, out_cap) -> i32`
     - `env.aegis_http_path(out_ptr, out_cap) -> i32`
     - `env.aegis_http_query(out_ptr, out_cap) -> i32`
     - `env.aegis_http_body(out_ptr, out_cap) -> i32`
     - `env.aegis_http_respond(status, body_ptr, body_len) -> i32`
   - 宿主绝不向 Wasm 暴露原始 socket、任意 HTTP Header 或原始凭据；后续身份/主体上下文将通过独立的只读 Identity 原语传递。

3. **计费、一次性提交与 Fail-Closed 交付**
   - 每次 `aegis_http_*` 调用都经过 `Grant::time_left()` 与 `host_calls` 原子扣减（维持 I03/I04）。
   - `aegis_http_respond` 仅接受 `200..=599` 状态码与不超过 `max_response_bytes` 的响应体，且单次执行最多允许提交一次（重复提交立即 trap）。
   - `aegis_http_respond` 仅把候选响应暂存在宿主会话中；只有 `handle()` 正常返回 `0` 且执行结束后的 `Grant::time_left()` 仍有效，宿主才交付响应。若客体未调用 `respond`、返回非 0、发生 trap 或期间被撤销/超时，候选响应被丢弃。

4. **平台边界与显式拒绝**
   - 根包新增可选 Cargo 特性 `http`（纳入 `default`）。
   - `aegis-builder` 在规划 Hermit 镜像时检测到 `capabilities.http` 将显式拒绝，避免静默降级。
   - 原生 `Grant::handle_http` 拒绝 `compute.isolate: true` 在进程内执行；旧标量 `query(i32) -> i64` 入口拒绝 ABI v3 清单。

**比较与代价**　相比让宿主调用 guest `alloc` 写入请求对象，Pull/Push 缓冲区契约把内存分配决策完全留在不可信客体内部（受 `StoreLimits` 限制），宿主只需做边界检查与单次拷贝，安全面最小且与 Blood `[u8]` / `mut [u8]` slice 原生匹配。代价是单次请求/响应受 64 KiB 上限约束，大文件上传/下载将留给后续大对象 Storage 原语（`GAP-007`）。

**证据与重审条件**　由 `tests/http_gateway.rs`、`aegis-builder` 单测与 `blood-safe-conformance/evolution-loop/targets/01-realworld-cms` Blood 端到端网关验证。当后续引入流式响应、多头部响应控制或 Hermit 网络栈对齐时重审本记录。

## 平台/入口进程隔离能力与生产默认行为（#18）

| 平台 / 入口 | 隔离机制 | 生产默认（`DeploymentMode::Production`） | 剩余信任假设 |
|---|---|---|---|
| **Linux 原生服务（`aegis serve`）** | 一次性子进程 + `RLIMIT_CORE=0` + `RLIMIT_AS=512MiB` + `PR_SET_NO_NEW_PRIVS=1` + Wasm 启动 SHA-256 钉扎 | **默认强制 `compute.isolate: true`**，缺失即拒绝启动；仅传 `--dev-no-isolate` 允许显式开发模式 | 依赖宿主 Linux 内核完整性；未启用独立命名空间/seccomp 过滤时仍需配合容器/systemd/VM |
| **macOS 原生服务（`aegis serve`）** | 一次性子进程 + `RLIMIT_CORE=0` + `sandbox_init(kSBXProfilePureComputation)` | **默认强制 `compute.isolate: true`**，初始化失败时 worker 返回 `FAILED(3)` 并拒绝执行 | 依赖 macOS Seatbelt 沙箱与内核完整性 |
| **其他原生平台（如未适配 OS）** | 无原生工作进程沙箱 | **默认拒绝启动/加载**（`PlatformIsolationSupport::Unsupported`） | 不应用于原生生产隔离部署 |
| **进程内 HTTP 网关（`HttpGatewayServer`）** | 仅 Wasm 线性内存与 fuel 隔离（无独立 OS 子进程沙箱） | `bind_with_mode(..., DeploymentMode::Production)` **直接拒绝启动**；显式 `Development` 模式亦在 `bind` 期拒绝 `compute.isolate: true` | 若需生产部署 ABI v3 HTTP 应用，须运行在独立 MicroVM / 容器 / Hermit 隔离边界之后 |
