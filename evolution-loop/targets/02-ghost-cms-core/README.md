# Target 2: Ghost Headless CMS Core (`TryGhost/Ghost`)

本目录保存 `TryGhost/Ghost`（锁定上游提交见 `upstream/UPSTREAM_SHA`）核心 Content API / Admin API 规范快照，以及冻结的黑盒契约测试套件（`conformance/*.hurl`），用于在 `blood-safe` 中验证以下真实 CMS 信任边界与原语演进：

## 1. 上游规范映射

| Ghost 上游源码（`upstream/`） | 路由与契约范围 | 对应迭代切片 | 驱动的 Aegis 可信原语 |
|---|---|---|---|
| `routes/admin-routes.js`、`routes/content-routes.js`、`endpoints/posts.js`、`endpoints/posts-public.js`、`endpoints/members.js` | Admin API (`/ghost/api/admin/posts`, `/members`) vs Content API (`/ghost/api/content/posts`, `/posts/slug/{slug}`, `/tags`) 角色门禁与字段级可见性 | `S2-02` | `GAP-009`（HTTP 路由 `required_roles` + Data 集合 `allowed_roles` 与宿主字段白名单投影 `readable_fields`） |
| `mappers/posts.js`（剥离 `mobiledoc`/`lexical`/私密草稿字段仅输出公开投影） | 草稿转发布（`draft -> published`）由宿主强制执行字段白名单投影并切换信息流标签 | `S2-03` | `GAP-006`（受控信息流降级原语 Declassification） |
| `endpoints/media.js` | 大对象媒体上传/读取/删除（> 4 KiB，如 12–32 KiB），保持租户配额原子预留/回滚与标签继承 | `S2-04` | `GAP-007`（大对象 Storage 扩展 + 前缀列举） |
| `endpoints/webhooks.js` | 发布后触发 `post.published` Webhook 外发，仅允许已降级公开载荷经 `Network` 外发，未降级草稿/会员 PII 被 M1 污点硬阻断（0 外发） | `S2-05` | `GAP-006`（Declassification + `Network.allow_sources` 联动） |

## 2. 冻结的黑盒契约套件（`conformance/`）

- `01_rbac_and_draft_isolation.hurl`（`S2-02`）：校验管理员与普通成员 RBAC 隔离（非管理员调用 Admin API 返回 `403` 且零 Wasm 执行）、草稿与 `internal_notes` / 会员 PII 绝不暴露给公开 Content API。
- `02_declassify_publish.hurl`（`S2-03`）：校验通过宿主降级原语将草稿发布为公开文章，公开 Content API 仅可见白名单字段（`id`、`slug`、`title`、`html`、`tags`、`published_at`），私有字段（`internal_notes`、`mobiledoc`）彻底剥离。
- `03_media_storage.hurl`（`S2-04`）：校验 > 4 KiB 媒体大对象上传、读取与删除闭环及配额回收。
- `04_publish_webhook.hurl`（`S2-05`）：校验发布事件经降级后外发 Webhook 成功，且私有字段与会员 PII 无法泄漏。

## 3. 安全不变量基线

除上述黑盒 Hurl 契约外，每个切片都必须在 Rust 集成测试中附带**允许路径 + 拒绝路径 + 恶意 Wasm 替换路径**并在宿主侧直接观测后端访问计数与存储状态，确保：
1. 恶意公开 Wasm 无法读取 `draft_posts` 或 `members` 集合。
2. 恶意管理 Wasm 无法绕过宿主降级白名单把 `internal_notes` / `members.email` 写入公开集合或发往 Webhook。
3. 大对象存储超配额或中途失败时配额原子回滚、跨租户隔离不退化。
