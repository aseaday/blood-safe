# ADR 0013: 大对象受控 Storage（>4 KiB）与宿主写/删角色门禁

- 状态：Accepted
- 日期：2026-12-28
- 关联缺口：`GAP-007`（Target 2 `S2-04` Ghost 媒体上传/读取/删除；Target 3 `S3-06` 发票文档导出）

## 背景与问题

既有 `capabilities.storage`（M4 / F03）已具备租户隔离、原子配额预留、回滚安全与来源标签继承，但存在两项由真实 CMS/ERP 媒体与文档场景暴露的信任边界缺口：

1. **4 KiB 单对象硬上限阻塞媒体与文档存储**：`src/policy.rs`、`src/grant.rs`、`src/runtime.rs` 与 `src/worker.rs` 将单对象缓冲硬编码为 `MAX_IO_BYTES = 4096`，无法承载 >4 KiB 的图片、附件或导出文档（例如 Ghost `POST /ghost/api/admin/media/upload` 与 `GET /ghost/api/content/media/{key}`）。
2. **公开读媒体与管理员写/删之间的客体隔离缺口**：在 Ghost CMS 中，匿名读者可通过公开路由读取已上传媒体（需要 `operations: [read]`），但上传与删除仅限管理员/编辑。若仅在 HTTP 路由层设置 `required_roles`，恶意 Wasm 替换件在响应公开路由时仍可调用 `aegis_storage_put` 或 `aegis_storage_delete` 篡改或销毁租户媒体对象。

## 决策

在保持既有 ABI 签名（`aegis_storage_get` / `aegis_storage_put` / `aegis_storage_delete`）100% 向后兼容的前提下，演进 `capabilities.storage` 与网关挂载能力：

1. **有界大对象上限 `MAX_STORAGE_OBJECT_BYTES = 65536`（64 KiB）**：
   - `capabilities.storage.max_object_bytes` 省略时仍默认 `min(max_bytes, 4096)`（向后兼容 `commerce.yaml`）。
   - 显式声明时允许范围扩大至 `1..=65536` 且不超过 `max_bytes`。
   - `Grant::storage_get` / `Grant::storage_put` 及 `src/runtime.rs` 绑定层均按 `policy.storage_max_object_bytes()` 执行线性内存有界读写；`src/worker.rs` 原生隔离 IPC 对 `STORAGE_PUT` 及回复帧提升至 `MAX_STORAGE_OBJECT_BYTES`，其余 `SECRET_MAC`/`NET_CALL` 仍维持 `MAX_IO_BYTES = 4096`。
   - 继续保持 `StorageBackend` 原子租户配额预留、覆盖重算、删除退款与 `FlowSource::TenantData { resource: "storage" }` + 对象历史 `sources` 单调污点继承。
2. **宿主强制 `storage.write_roles` 门禁**：
   - 新增可选字段 `capabilities.storage.write_roles`（0–16 个合法角色名，默认空表示向后兼容任何调用方）。
   - 非空时，`Grant::storage_put` 与 `Grant::storage_delete` 必须在触达 `StorageBackend` 前验证当前 `SubjectContext` 持有至少一个白名单角色；未认证或角色不匹配立即 fail-closed 拒绝且**不产生后端写入、删除或配额变更**。
3. **HTTP 网关挂载与 Hermit 显式拒绝**：
   - `HttpGatewayServer` 新增 `with_storage(&dyn StorageBackend)`，将租户持久化/内存存储接入 ABI v3 请求生命周期。
   - `aegis-builder` 对 Hermit 显式拒绝 `storage_max_object_bytes > 4096` 或声明 `storage.write_roles` 的清单（避免在 Hermit 上静默降级或突破 4 KiB 缓冲假设），同时保留无扩展的 `commerce` Hermit 镜像可用。

## 负面影响与权衡

- 64 KiB 单对象上限覆盖轻量 CMS 媒体 JSON/Base64 载荷与 ERP 文档导出，但超大型视频/流式上传（MB 级）仍需未来引入分块流式句柄协议，本 ADR 刻意保持无状态单次有界拷贝以维持 `I05` 内存可预测性。
- `write_roles` 将 `put` 与 `delete` 统一收口为写权限集合；若未来出现“可上传不可删除”细粒度需求，可再按正交字段向后兼容扩展。

## 验证要求

- 清单校验测试：拒绝 `max_object_bytes > 65536`、`> max_bytes`、非法角色名与过多角色。
- 允许路径：管理员写入/读取 >6 KiB 对象、宿主观测 `tenant_usage()` 精确记账并在删除后全额退款。
- 拒绝路径：超 `max_object_bytes`、超租户 `max_bytes` 配额（原子回滚不损坏既有对象）、匿名/`member` 调用 `put`/`delete` 时宿主观测 0 变更。
- 恶意 Wasm 替换路径：
  1. 公开请求中恶意 Wasm 尝试调用 `aegis_storage_put` / `aegis_storage_delete` → 被 `write_roles` 硬阻断，宿主存储与配额 0 变更；
  2. 恶意 Wasm 读取带高密污点的 >4 KiB 存储对象后尝试通过仅允许 `public` 的 `Network` 操作外发 → M1 信息流门禁硬阻断且 0 出网调用。
- Hermit Builder 单测确认显式拒绝 >4 KiB 存储或 `write_roles`，同时 `examples/commerce.yaml` 继续通过。
