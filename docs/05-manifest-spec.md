# 05 Manifest 实现规约

本章记录 [Manifest::parse](../src/policy.rs) 的现有输入。ABI 使用版本号 1，YAML 本身没有 version 字段。新字段在解析器支持之前会被拒绝。应用可以建议策略变更，只有可信部署层应当选择生效清单。当前由本地操作者保证这一点。

## 可运行示例

以下清单与[订单样例](../examples/orders.yaml)一致。

```yaml
application: orders
capabilities:
  database:
    resources: [orders]
    operations: [read]
    isolation: tenant
  compute:
    memory_pages: 128
    fuel: 100000
    host_calls: 1
    timeout_ms: 2000
```

最小权限配置可参考[纯计算样例](../examples/compute.yaml)，缺省 database，host_calls 为 0。可选的顶层内核配置示例如下。

```yaml
kernel:
  allocation_stats: false
  tcp_loopback: true
  virtio_fs: false
```

## 字段和默认值

| 路径 | 类型和约束 | 省略时 |
|---|---|---|
| application | 字符串，去除首尾空白后非空。原字符串保留 | 拒绝 |
| capabilities | 对象 | 拒绝 |
| capabilities.database | 可选对象，缺失或 null 均不开放读取 | 禁用 |
| database.resources | 列表，唯一支持的枚举值是 orders | 对象存在时必填 |
| database.operations | 列表，唯一支持的枚举值是 read | 对象存在时必填 |
| database.isolation | 枚举 tenant | 对象存在时必填 |
| capabilities.data | 可选对象（ADR 0010 / 0011 / 0012 / 0014），含 `isolation: tenant`、`collections`（1–64 项 `{name, operations, unique_fields?, filter_fields?, owner_scoped?, allowed_roles?, readable_fields?}`；当 `readable_fields` 非空时宿主仅向 Wasm 返回白名单字段且要求 `filter_fields` 为其子集）、可选 `declassifications`（0–32 项 `{name, from_collection, to_collection, allowed_fields, required_roles?}` 宿主受控降级规则）、可选 `transactions`（布尔，默认 `false`）与 `max_tx_ops`（1–32，默认 16，启用多记录原子事务批次）、可选 `max_record_bytes`（1–65536，默认 16384）与 `max_query_limit`（1–100，默认 50） | 禁用 |
| capabilities.secrets | 可选对象，含 `isolation: tenant` 与可选 `operations`（MAC 操作名）、`password_auth`（布尔值）、`token_issuers`（`{name, ttl_seconds, allowed_roles}` 角色受限签发者列表） | 禁用 |
| capabilities.network | 可选对象，含 `max_calls`（0–1000）与 `operations` 目录项（`name`、`recipient`、`destination`、`operation`、`purpose`、`max_response_bytes`、`allow_sources`（支持 `public`/`tenant_orders`/`tenant_storage`/`tenant_data`/`secret_derived`/`{declassified: <rule>}`）） | 禁用 |
| capabilities.storage | 可选对象（ADR 0006 / 0013），含 `operations`（`read`/`write`/`delete`）、`isolation: tenant`、`max_bytes`（1–16 MiB）、可选 `max_object_bytes`（1–65536，默认 `min(max_bytes, 4096)`）与可选 `write_roles`（0–16 个合法角色名，非空时宿主对 `put`/`delete` 强制角色校验） | 禁用 |
| capabilities.http | 可选对象（ABI v3，ADR 0008 / 0011），含 `routes`（1–128 条 `{method, path, auth?, required_roles?, allow_sources?}` 白名单，`auth` 可选 `public`/`optional`/`required`，默认 `public`；声明 `required_roles` 时必须 `auth: required`，网关在启动 Wasm 前拒绝未命中角色；声明 `allow_sources` 时交付暂存 HTTP 响应前按 M1 信息流策略强校验，不合规返回 `403 response_flow_denied`；匹配时字面段更多的路由严格优先于 `{param}` 参数路由，与清单书写顺序无关）、可选 `max_request_bytes` 与 `max_response_bytes`（1–65536，默认 16384） | 禁用 |
| capabilities.identity | 可选对象，含只读字段列表 `read`（`subject` / `roles`） | 禁用 |
| capabilities.clock | 可选对象，含粗粒度精度 `resolution_ms`（整数 100–60000，默认 1000） | 禁用 |
| capabilities.compute | 预算对象 | 拒绝 |
| compute.memory_pages | 整数 1 至 2048，每页 65536 字节 | 拒绝 |
| compute.fuel | 整数 1 至 100000000 | 拒绝 |
| compute.host_calls | 整数 0 至 10000 | 拒绝 |
| compute.timeout_ms | 整数 1 至 60000，单位为毫秒 | 5000 |
| compute.isolate | 布尔值，要求原生工作进程的平台限制 | false |
| kernel | 可选对象 | 三个开关均关闭 |
| kernel.allocation_stats | 布尔值，启用 Hermit 分配统计 | false |
| kernel.tcp_loopback | 布尔值，启用 TCP 和回环实现 | false |
| kernel.virtio_fs | 布尔值，编译 Virtio-FS 驱动 | false |

表内 `database`、`data`、`secrets`、`network`、`storage`、`http`、`identity`、`clock` 和 `compute` 是 `capabilities` 下的相对路径。各对象均拒绝未知字段。资源或操作列表为空时不授权，重复出现同一值不会增加权限或额度。`host_calls` 为零且拥有读取能力时，导入可通过，首次调用在扣费时失败。未编译对应 Cargo 特性（`orders`、`data`、`secrets`、`network`、`storage`、`http`）的目标会拒绝要求相应能力的策略。

## 分层约束

- 服务、CLI、SDK 和 Builder 从文件读取时限制清单为 16384 字节。库函数直接接收字符串，调用者自行限制输入。
- SDK generate 对应用名额外施加 `^[a-z][a-z0-9_]{0,63}$`。通用解析器不强制此规则。名称只用于标识，不能用作用户、租户或可信发布身份。
- 原生执行不会因为 kernel 开关获得新接口。Hermit Builder 将内核字段以及 `orders`/`secrets`/`network`/`storage` 能力映射到固定 Cargo 特性；`isolate: true` 拒绝 Hermit 打包和进程内 `Grant::run`/`Grant::handle_http`；`capabilities.http`、`capabilities.data`、`capabilities.identity`、`capabilities.clock`、`secrets.password_auth` 与 `secrets.token_issuers` 当前在 Hermit Builder 中显式拒绝。
- 服务启动时加载清单，变更文件后需重启服务才能采用新策略。镜像中嵌入清单，变更后需重新构建并部署。

## 拒绝示例与拓展规则

`operations: [write]`（在 `database` 下）、`isolation: public`、`timeout: 5s`、`memory: 128MB`、`kernel.network: true` 以及顶层 `delegation` 都不在当前 YAML 语法内。

未来扩展先定义缺省拒绝语义、平台支持与兼容策略。需要破坏旧语义时，应显式区分格式版本并做迁移测试。不得把旧清单中的空列表解释为通配授权。回归入口为[运行时测试](../tests/runtime.rs)、[原语测试](../tests/primitives.rs)、[Builder 单测](../src/bin/aegis-builder.rs)与[SDK 测试](../tests/sdk.rs)。
