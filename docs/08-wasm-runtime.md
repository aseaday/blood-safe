# 08 Wasm ABI v1/v2/v3、进程协议与审计

## Wasm 契约

| 方向 | 符号 | 类型 | 语义 |
|---|---|---|---|
| 必需导出（ABI v1/v2） | `query` | `(i32) → i64` | 宿主传入一次请求的参数，解释结果由应用决定 |
| 必需导出（ABI v3） | `handle` | `() → i32` | 声明 `capabilities.http` 时的请求入口；返回 `0` 且通过授权复查后才交付响应 |
| 可选导出 | `__wasm_call_ctors` | `() → ()` | 存在时由宿主在 start 后、入口前调用 |
| 条件导出（ABI v2/v3） | `memory` | Linear Memory | 导入任一缓冲区原语或启用 ABI v3 时必须导出，供宿主做有界读写 |
| 条件导入（ABI v1） | `env.aegis_order_cents` | `(i32) → i64` | 输入订单号，输出同租户金额的分值或 -1 |
| 条件导入（ABI v2） | `env.aegis_secret_mac` | `(i32,i32,i32,i32,i32,i32) → i32` | 受限操作名 + 消息字节 → 写入 32 字节 HMAC-SHA256 标签（原始密钥不暴露） |
| 条件导入（ABI v2） | `env.aegis_net_call` | `(i32,i32,i32,i32,i32,i32) → i32` | 目录操作名 + 请求字节 → 经 M1 信息流与预算校验后调用受控传输并写回响应 |
| 条件导入（ABI v2 / ADR 0013） | `env.aegis_storage_get` | `(i32,i32,i32,i32) → i32` | 租户逻辑键 → 继承对象来源标签并写回字节数（上限 `max_object_bytes` ≤ 64 KiB），不存在返回 -1 |
| 条件导入（ABI v2 / ADR 0013） | `env.aegis_storage_put` | `(i32,i32,i32,i32) → i32` | 租户逻辑键 + 载荷（上限 `max_object_bytes` ≤ 64 KiB）→ 校验 `write_roles`、原子配额预留并持久化当前来源标签，返回版本号 |
| 条件导入（ABI v2 / ADR 0013） | `env.aegis_storage_delete` | `(i32,i32) → i32` | 租户逻辑键 → 校验 `write_roles`、删除对象并释放配额，返回 1 或 0 |
| 条件导入（ABI v3） | `env.aegis_http_method` / `path` / `query` / `body` | `(i32,i32) → i32` | 拉取经路由白名单与体积校验的只读请求字段（上限 `max_request_bytes` ≤ 64 KiB） |
| 条件导入（ABI v3） | `env.aegis_http_respond` | `(i32,i32,i32) → i32` | 一次性暂存状态码（200–599）与响应体（上限 `max_response_bytes` ≤ 64 KiB）；客体返回 `0` 后还需通过路由 `allow_sources` 信息流检查与可选 `HttpAuditSink` 落盘才交付客户端（否则 `403`/`503`） |
| 条件导入（ADR 0009） | `env.aegis_identity_subject` / `roles` | `(i32,i32) → i32` | 只读获取可信宿主绑定的已认证主体 ID 或逗号分隔角色列表（匿名返回 `0`） |
| 条件导入（ADR 0009） | `env.aegis_clock_now_ms` | `() → i64` | 返回按 `resolution_ms`（≥ 100 ms）向下取整的粗粒度时间戳 |
| 条件导入（ADR 0009） | `env.aegis_secret_password_hash` / `verify` | `(i32,i32,i32,i32) → i32` | 宿主侧租户隔离加盐 PBKDF2-HMAC-SHA256 哈希与常量时间校验（原始 pepper 不出宿主） |
| 条件导入（ADR 0009） | `env.aegis_secret_token_issue` | `(i32,i32,i32,i32,i32,i32,i32,i32) → i32` | 按策略 `allowed_roles` 与 `ttl_seconds` 签发租户隔离 HMAC-SHA256 会话令牌 |
| 条件导入（ADR 0010） | `env.aegis_data_get` / `insert` | `(i32,i32,i32,i32,i32,i32) → i32` | 同租户具名集合按 ID 读写 JSON 对象；`get` 缺失返 `-1`，`insert` 唯一冲突返 `-2`、非 owner 返 `-3` |
| 条件导入（ADR 0010） | `env.aegis_data_update` | `(i32,i32,i32,i32,i32,i32,i32) → i32` | 支持乐观锁 `expected_version` 与 `owner_scoped` 校验；冲突码 `-1`/`-2`/`-3`/`-4` |
| 条件导入（ADR 0010） | `env.aegis_data_delete` | `(i32,i32,i32,i32) → i32` | 删除同租户记录（含 `owner_scoped` 校验），返回 `1`（已删）、`0`（不存在）或 `-3`（越权） |
| 条件导入（ADR 0010） | `env.aegis_data_query` | `(i32,i32,i32,i32,i32,i32,i32,i32) → i32` | 按 `filter_fields` 白名单条件与有界 `limit`/`offset` 倒序分页返回 JSON 数组 |
| 条件导入（ADR 0012） | `env.aegis_data_declassify` | `(i32,i32,i32,i32,i32,i32) → i32` | 宿主按声明规则从源集合裁剪白名单字段写入目标集合并附加 `Declassified` 来源标签（不清除既有污点）；源缺失返 `0`，越权即 trap |
| 条件导入（ADR 0014） | `env.aegis_data_tx` | `(i32,i32) → i32` | 单次有界批次多记录原子事务（1–`max_tx_ops` 项 `insert`/`update`/`delete`，支持 `expected_version` 与 `if_match`）；全成功返已提交项数，冲突返 `-1`/`-2`/`-3`/`-4` 并整批回滚，越权即 trap |

[ABI 校验器](../src/abi.rs)不禁止全部额外导出，但不向它们授予新权限。只允许指定名称与签名的导入。没有 WASI、直接文件、网络、环境变量、任意 SQL 或原始密钥接口。客体可以自行调用其内部函数，不能依据构造函数恰好执行一次来维护安全状态。

## 加载顺序

1. [执行器](../src/runtime.rs)限制输入为不超过 4 MiB 的 Wasm 二进制。WAT 仅用于测试，先转二进制。
2. 建立启用 fuel 的 Wasmi 引擎并解析模块。检查 `query`、可选构造器、每个导入以及 ABI v2 所需的导出 `memory`。静态检查不实例化模块。
3. 建立当前请求的 Store。最多一个线性内存和一张表，表最多 4096 项，内存受清单页数限制，增长失败触发 trap。
4. 设置 fuel，按编译特性和策略注册宿主函数。实例化并执行 start，随后调用可选构造器和 query。所有阶段共享同一个 Store。
5. 业务结果不是可信事实。宿主只在必要的检查通过后交付结果。陷阱不会自动撤销已经发生的宿主副作用。

## 原生协议

[工作进程](../src/worker.rs)由[父进程](../src/main.rs)以当前程序路径启动。父进程清空继承环境后注入 AEGIS_POLICY，参数携带模块路径和请求值。清单不应含秘密。工作进程先读模块，再应用可选平台隔离，随后执行 Wasm。以下是内部协议，和 Wasm 函数签名是两层接口。

| 通道 | 长度 | 编码 |
|---|---:|---|
| 客户 → 服务 | 4 字节 | i32 小端订单号。客户不传租户 |
| 服务 → 客户 | 9 字节 | 第 1 字节为 1 表示成功，后 8 字节为小端 i64。失败时全零或连接失败 |
| 工作进程 → 父进程（标量） | 9 字节 | 1 字节标签与小端 i64。READ=1，DONE=2，FAILED=3 |
| 工作进程 → 父进程（缓冲） | 9 + len1 + len2 字节 | 1 字节标签（SECRET_MAC=4、NET_CALL=5、STORAGE_GET=6、STORAGE_PUT=7、STORAGE_DELETE=8）+ 两个小端 u32 长度（SECRET/NET ≤ 4096，STORAGE_PUT 载荷 ≤ 65536）+ 载荷 |
| 父进程 → 工作进程 | 8 字节 / 4+N 字节 / 1 字节 | READ 回复 8 字节 i64；字节类回复 4 字节状态/长度（-1 表缺失，N ≤ 65536）+ N 字节；PUT 回复 u64 版本；DELETE 回复 1 字节布尔。失败时终止请求 |

READ 的参数必须能转回 i32。DONE 只有在工作进程成功退出后才接受。FAILED 值 1 表示模块加载失败，3 表示平台隔离失败，2 表示执行或校验失败。其他标签、缺失结果及不完整数据均不能产生成功交付。没有版本协商、帧重排或并行复用。

父进程由单独线程读取固定帧，主循环按授权剩余时间等候。超时或异常时尝试杀死并回收子进程。文件、审计与管道同步 I/O 本身没有硬实时保证。服务端对每个连接设置一秒读写超时，客户端读取响应超时为 65 秒。服务连接按顺序处理。

## 数据与审计契约

[表结构](../examples/schema.sql)定义 principals、orders 和 audit。订单主键为 tenant 与 id，金额范围为 0 至 4294967295。服务每请求开启已存在的 SQLite 库，设置 100 ms 忙等待、trusted_schema 关闭和同步级别 FULL。UID 与原租户匹配但订单不存在时 LEFT JOIN 产生空值。绑定失效时没有匹配主体，触发拒绝。

| 事件 | 结果 | 可推断的事实 |
|---|---|---|
| grant | issued、denied | 授权签发或主体未绑定 |
| orders.read | allowed、denied | 可信层是否允许完成读取。allowed 不表示订单存在 |
| query | ok、failed、timeout | 代理执行结果。ok 不证明客户已经收到回复 |

命令行以 JSON 行写入 stderr，服务另存审计表。关联字段包括毫秒时间、请求编号、应用和租户，服务数据库另含 UID。PID 用于原生日志，服务请求编号来自 SQLite random()，不作身份凭证。错误输出可能只有 error 或 request_failed。日志不应记录订单金额和密钥。

新增协议字段应同步修改读写两端及负例。涉及不兼容帧时先设计版本协商或同时替换两端。不能借用 DONE 中的业务值传递可信授权。
