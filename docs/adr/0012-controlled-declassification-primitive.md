# ADR 0012：宿主受控信息流降级原语（Declassification）

## 状态

已采纳（原生运行时、M1 信息流门禁与 SDK 落地；Hermit `aegis-builder` 沿用既有策略对 `capabilities.data` 显式拒绝）。

## 背景与问题

在复刻 `TryGhost/Ghost` 的“草稿发布（Draft → Published）”与“发布 Webhook 外发”流程（`GAP-006`）时，面临信息流安全中的经典两难：

1. 草稿记录存放在敏感集合 `draft_posts` 中，包含仅限内部编辑可见的私密字段（如 `internal_notes`、`mobiledoc`）；公开接口与外部 Webhook 只能获取白名单公开字段（如 `id`、`slug`、`title`、`html`、`tags`、`published_at`）。
2. 若让不可信 Wasm 直接读取 `draft_posts` 再自行挑选字段写入 `published_posts` 或调用 `Network`，会破坏 `I01` 与 `F02`：恶意 Wasm 可将 `internal_notes` 或同期读取的 `members` PII 偷偷夹带进公开集合或外发载荷。
3. `src/flow.rs` 已定义 `FlowSource::Declassified { tenant, rule }`，但 Manifest、`Grant` 与 Wasm ABI 尚无面向业务的声明式降级通道，且 `NetworkOperationPolicy::allows_source` 一直对 `FlowSource::Declassified` 返回 `false`。

## 约束

- 不可信 Wasm 绝不可自行清除或降级 `Grant` 上已累积的 `TenantData` / `SecretDerived` 污点标签。
- 字段裁剪与目标集合写入必须完全由可信宿主执行，私密字段永不因降级操作进入 Wasm 线性内存。
- 必须保持 `I01–I07` 与 `F01–F04` 零退化，以及 ABI v1/v2/v3 既有应用 100% 向后兼容。

## 决定

1. **Manifest 声明式降级规则（`capabilities.data.declassifications`）**：
   - 每条规则声明：`name`（唯一标识符）、`from_collection`、`to_collection`（两者须已声明且互异）、`allowed_fields`（非空顶层白名单字段，最多 64 项，且若 `to_collection` 声明了 `readable_fields`，则 `allowed_fields` 必须为其子集）及可选 `required_roles`（最多 16 项）。
2. **宿主受控降级导入（`env.aegis_data_declassify`）**：
   - 签名：`(rule_ptr, rule_len, id_ptr, id_len, out_ptr, out_cap) -> i32`，仅当 Manifest 声明了 `data.declassifications` 时允许导入，要求导出 `memory`。
   - 返回语义：`> 0` 为宿主写入线性内存的脱敏投影字节长度；`0` 表示源记录不存在；越权规则/角色、未授权导入或超限一律 fail-closed trap。
   - 宿主执行顺序：复查 `time_left()` → 查规则并校验 `rule.allows_subject` 与 `from_collection.allows_subject`（拒绝时 0 后端访问）→ 校验 `id` → 扣减 `host_calls` → 宿主直读 `from_collection[id]` → 若 `"published_at"` 在 `allowed_fields` 中且源记录缺失/为 `null` 则由宿主按粗粒度 `Clock` 注入 UTC ISO-8601 时间戳 → 严格按 `allowed_fields` 白名单裁剪 JSON 对象 → 由宿主直接 upsert 写入 `to_collection[id]`（客体自身无需对 `to_collection` 拥有写权限）→ 向 `Grant` 附加 `FlowSource::Declassified { tenant, rule }`（**绝不清除**既有高密污点）→ 返回脱敏字节。
3. **与 M1 Network 出口联动**：
   - 扩展 `FlowSourceSpec` 支持 `declassified: <rule_name>`；`NetworkOperationPolicy::allows_source` 仅当 `tenant` 与 `rule` 精确匹配时放行 `FlowSource::Declassified`。
   - 因而：仅调用 `Data.declassify("publish_post", id)` 再调用 `Network.call("publish_webhook", proj)` 时，请求来源集合仅含 `{PublicInput, Declassified("publish_post")}`，安全放行；若恶意 Wasm 在同一请求中还读取了 `members` 或 `draft_posts`，`TenantData` 污点单调留存，M1 门禁硬阻断外发（0 出网调用）。

## 负面影响与权衡

- 当前降级规则支持顶层 JSON 字段白名单投影与受控 `published_at` 盖章，不支持任意脚本/表达式变换，以维持可信底座极小且可审计。
- Hermit 平台继续在 `aegis-builder` 显式拒绝 `capabilities.data`（含 `declassifications`）。

## 证据

- `tests/declassification.rs`：覆盖清单校验、未授权导入静态拒绝、允许路径（草稿降级发布 + 授权 Webhook 外发）、拒绝路径（匿名/低权角色 0 后端访问、未知规则）以及恶意 Wasm 替换路径（同时读 `members`/`draft_posts` 后调用 `declassify` 企图经 Webhook 外泄被 M1 阻断且 0 出网调用；直接写只读 `published_posts` 被拒绝且 0 写入）。
- `blood-safe-conformance/evolution-loop/targets/02-ghost-cms-core/conformance/02_declassify_publish.hurl`：基于真实 Blood 编译的 Ghost CMS Core 端到端通过。
