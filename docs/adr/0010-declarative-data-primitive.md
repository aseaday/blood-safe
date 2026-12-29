# ADR 0010 · 声明式通用 Data 资源原语（零任意 SQL）

**状态**　已采纳（原生运行时、内存与 SQLite 参数化后端、HTTP 网关与 SDK 已落地；Hermit 打包器对 `capabilities.data` 显式拒绝，避免静默降级）。

**背景**　既有 `capabilities.database` 仅硬编码了只读 `orders` 金额点查（`aegis_order_cents(i32) -> i64`）。复刻 RealWorld Conduit CMS（`S1-02`–`S1-06`）、Ghost CMS（Target 2）与 InvenTree/Crater ERP（Target 3）时，业务需要多集合结构化 CRUD、唯一约束（如 `username`/`email`/`slug`）、有界条件过滤分页、记录所有权隔离以及乐观并发控制（CAS 版本号），同时绝不能把任意 SQL 拼接交给不可信 Wasm。

**决定**　在保持原有 `capabilities.database`（`orders.read`）100% 向后兼容的前提下，引入可选能力 `capabilities.data`：

1. **Manifest 声明式集合策略**
   - 每个集合显式声明 `name`、`operations`（`get`/`insert`/`update`/`delete`/`query` 子集）、可选 `unique_fields`、可选 `filter_fields`（条件查询白名单）及可选 `owner_scoped: bool`（默认 `false`）。
   - 全局声明 `isolation: tenant`、`max_record_bytes`（1–65536，默认 16384）与 `max_query_limit`（1–100，默认 50）。

2. **五项正交宿主原语（零任意 SQL）**
   - `env.aegis_data_get(col, id, mut out) -> i32`：按同租户逻辑主键读取 JSON 对象字节，不存在返回 `-1`。
   - `env.aegis_data_insert(col, id, doc) -> i32`：校验 JSON 对象与体积、强制检查主键与 `unique_fields` 原子唯一性；成功返回版本号 `1`，主键/唯一冲突返回 `-2`，`owner_scoped` 缺失已认证主体返回 `-3`。
   - `env.aegis_data_update(col, id, expected_version, doc) -> i32`：支持乐观锁（`expected_version > 0` 时要求精确匹配），校验唯一约束与 `owner_scoped` 所有权；成功返回新版本号（`>= 2`），不存在返回 `-1`，唯一冲突返回 `-2`，非 owner 返回 `-3`，版本冲突返回 `-4`。
   - `env.aegis_data_delete(col, id) -> i32`：校验 `owner_scoped` 所有权并删除同租户记录；已删除返回 `1`，不存在返回 `0`，非 owner 返回 `-3`。
   - `env.aegis_data_query(col, filter, limit, offset, mut out) -> i32`：接受空过滤或 `field=value&...`，宿主校验所有字段均在 `filter_fields` 白名单且 `1 <= limit <= max_query_limit`，按更新/插入序倒序分页返回 JSON 数组。

3. **安全不变量与可信执行点**
   - **I02 租户与所有权隔离**：所有记录由宿主按 `Grant.tenant()` 隔离；`owner_scoped: true` 集合在插入时强制绑定 `Grant.subject()` 为记录所有者，更新/删除时在宿主侧强制核对 `record.owner == current_subject`，即使替换成恶意 Wasm 也无法越权篡改他人记录。
   - **I03/I04 预算与撤销**：每次调用前扣减 `host_calls` 并检查 `time_left()`，后端返回后再次检查 `time_left()`。
   - **M1 信息流污点**：任何 `get`/`query` 均在访问后端前打上 `FlowSource::TenantData { tenant, resource: "data:<collection>" }` 污点，阻止未批准外发。
   - **SQLite 安全配置**：持久后端 `SqliteDataBackend` 启用 `PRAGMA trusted_schema = OFF; PRAGMA synchronous = FULL;` 并仅执行固定参数化语句，不拼接任何客体输入为 SQL 标识符或表达式。

**负面影响与边界**　
- 单条记录与单次查询结果受 `max_record_bytes`（≤ 64 KiB）与 `max_query_limit`（≤ 100）约束；跨多集合原子事务留待 `GAP-008`（Target 3 ERP）继续扩展。
- Hermit 打包器对 `capabilities.data` 显式拒绝，保持无 `data` 特性的 Hermit 镜像可用。

**证据与重审条件**　由 `tests/data_primitive.rs`（覆盖允许、拒绝、唯一冲突、CAS 乐观锁、跨租户与跨主体恶意 Wasm 替换、SQLite 持久化重启及信息流拦截）、`aegis-builder` 单测与 Blood `conduit_cms` 集成验证。
