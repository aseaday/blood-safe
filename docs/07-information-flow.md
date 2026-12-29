# 07 信息流控制设计与入口边界

**状态：M1 请求级保守信息流控制已在可信 Rust 层全面落地并接入运行时执行（[`src/flow.rs`](../src/flow.rs)、[`src/grant.rs`](../src/grant.rs)、[`src/policy.rs`](../src/policy.rs)、[`src/http.rs`](../src/http.rs)），覆盖 `orders`、`secrets`、`network`、`storage`、`data`、`declassify`、`data_tx` 与 ABI v3 HTTP 响应门禁。**

开放两个接口各自的权限，并不能自动说明从第一个接口流到第二个接口的数据是安全的。首版采用**请求级保守单调标记**：客体内部任意计算都可能依赖已读数据，因此任何敏感读取、命中、未命中或可观察错误都会在访问后端前向 `Grant` 合并来源标签，且绝不允许客体清除、重命名或伪造标签（同一 `Grant` 上替换 Wasm 模块亦保留来源集合）。

---

## 一、各入口安全边界与部署责任矩阵

| 入口 | 可信身份来源 | 接收者与信息流策略 | 审计要求 | 拒绝行为 | 外部/部署方责任 |
|---|---|---|---|---|---|
| **原生服务（`aegis serve`）** | Unix 套接字对端凭据（`SO_PEERCRED` / `getpeereid`）经静态映射表解析为租户与主体，或启用签名/令牌认证器 | 返回 `i64` 给已认证调用方；所有出站 `network` 调用由 `Grant::network_call` 按 `allow_sources` 强制检查 | **强制 I06**：审计写入 SQLite 成功后才返回业务结果；失败直接返回错误 | 鉴权/策略/信息流/审计失败均返回统一错误且不交付业务结果；出站拒绝时传输层调用数为 0 | 保护操作系统 UID 分配、SQLite 审计库宿主权限、以及外部异地归档（见 #21） |
| **HTTP 网关（`HttpGatewayServer`）** | 路由 `auth: public \| optional \| required`；认证路由由宿主验签令牌绑定不可伪造 `SubjectContext(subject_id, roles)` 并检查 `required_roles` | 1. 若路由声明 `allow_sources`，在交付暂存 HTTP 响应前按 M1 来源集合校验，违规则拒收；<br>2. 未声明 `allow_sources` 时，由 `auth` + `required_roles` + 集合 `allowed_roles` / `readable_fields` 控制受众；<br>3. 路由内触发 `network` 同样受 `network.operations[].allow_sources` 硬门禁 | **按配置强制（`with_audit`）**：挂载 `HttpAuditSink` 后，审计落盘成功前绝不向客户端写回成功响应（失败返回 `503 audit_unavailable`）；未挂载时仅作开发/无审计原型模式 | 未授权路由 `404`；缺/错令牌 `401`；缺角色 `403`（Wasm 零执行）；响应信息流拒绝 `403 response_flow_denied`（不交付暂存体）；审计失败 `503` | 生产部署须挂载持久化 `HttpAuditSink`、配置 TLS 终结/前置反代、为公开路由显式声明 `allow_sources` |
| **网络适配器（`NetworkBackend`）** | 继承 `Grant` 绑定的租户与 `NetworkCallRecord` | `Grant::network_call` 校验目录名、接收者、操作、用途及全部来源（含 `Declassified`）；真实适配器再执行 `EgressGuard`（DNS 解析后实际 IP + 每跳重定向）与 TLS 主机名/证书校验 | 由调用方入口或适配器记录最少必要元数据（绝不记录原始密钥或敏感载荷） | 信息流/预算/SSRF/TLS 拒绝时不发出请求，返回统一错误 | 禁止将 `MemoryNetworkBackend` 用于生产；生产须接入带 `EgressGuard` 与 TLS 校验的真实适配器（见 #17） |

---

## 二、共享 `Grant` 的并发信息流语义

`Grant` 支持跨线程共享（`Sync`），但所有改变或检查信息流状态的敏感操作通过 `Grant` 内部的 **`flow_gate` 互斥锁**串行化（锁序固定为 `flow_gate -> sources`，无死锁）：

1. **读取/打标路径**（`read_order`、`secret_mac`、`data_get`、`data_query`、`data_tx`、`data_declassify`、`storage_get`）：在触达后端前获取 `flow_gate` 并单调写入对应 `FlowSource`（`storage_get` 读取后同样在 `flow_gate` 下继承对象存储的历史 `sources`）。
2. **外发与交付路径**（`network_call` 与 `handle_http` 最终响应流检）：在 `flow_gate` 保护下读取 `sources` 快照并完成全量许可检查；`network_call` 持锁直至 `backend.call()` 返回。
3. **线性化保证**：任何并发线程都无法在 `network_call` 执行期间偷偷读取敏感数据并向共享 `Grant` 注入未授权污点；反之，一旦任意线程在 `flow_gate` 下完成敏感打标，后续所有未获批准的外发均立即观察到该标签并拒绝（传输层调用数为 0）。

```text
读取前    校验授权与预算 → 获取 flow_gate 合并来源 → 访问后端 → 返回受限结果
发送前    获取 flow_gate → 校验授权、接收者、用途和全部来源 → 预留预算 → 同步调用后端 → 释放 flow_gate
HTTP交付  客体返回 0 → 校验 time_left → 获取 flow_gate 校验路由 allow_sources → 写入审计 → 返回响应
拒绝时    不调用传输后端 / 不写回暂存响应体 → 记录最少必要元数据 → 返回统一错误
```

---

## 三、受控降级（Declassification）与防洗白规则

详见 [ADR 0012](adr/0012-controlled-declassification-primitive.md)：
- 只有宿主执行的 `aegis_data_declassify` 可按清单声明的 `allowed_fields` 投影字段并写入客体只读目标集合。
- 降级仅**单调附加** `FlowSource::Declassified { tenant, rule }`，**绝不清除**请求内已有的 `TenantData`、`TenantStorage` 或 `SecretDerived` 污点，从而从根源阻断“先读私密记录再调降级洗白”的攻击。

---

## 四、验证分层：Verus 证明 vs Rust 运行时测试 vs 外部假设

| 验证层 | 覆盖范围 | 当前证据 |
|---|---|---|
| **Verus 形式化模型** | 纯状态机不变量：预算单调非负、撤销单调不可恢复、委托不可扩权、M1 保守污点单调累积与降级不洗白（见 [`verification/verus/grant_core.rs`](../verification/verus/grant_core.rs)） | 独立 `verus` 目标 11 项性质验证（详见 [12-formal-verification.md](12-formal-verification.md)） |
| **Rust 运行时与差分测试** | 策略解析、ABI 静态拒绝、Wasm 线性内存边界、真实 TCP `HttpGatewayServer` 公开/认证路由响应流拦截、审计失败 `503` 拒交付、共享 `Grant` 并发交错、`Storage` 跨对象污点继承、恶意 Wasm 替换 | [`tests/flow.rs`](../tests/flow.rs)、[`tests/declassification.rs`](../tests/declassification.rs)、[`tests/large_storage.rs`](../tests/large_storage.rs)、[`tests/http_flow_audit_concurrency.rs`](../tests/http_flow_audit_concurrency.rs)、[`tests/formal_model.rs`](../tests/formal_model.rs) |
| **外部依赖与未覆盖假设** | 侧信道（计时、缓存、流量大小）、宿主操作系统/内核完整性、外部 TLS CA 与网络基础设施、SQLite 离线磁盘物理安全 | 须由部署架构、运维权限与独立安全评估补齐（追踪见 #15–#22） |
