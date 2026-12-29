# 架构决策记录

这些记录整理当前工程已经采用的选择与仍在讨论的建议。它们不代表已经实施的组织审批制度。变更已有决策时保留原记录，添加后继编号与替代关系。

| 编号 | 决定 | 状态 |
|---|---|---|
| [0001](0001-wasm-boundary.md) | 将任意业务 Wasm 视为不可信，用共享 ABI 做准入 | 已采用 |
| [0002](0002-authority.md) | 部署策略决定权限上界，请求授权绑定租户 | 已采用，角色分离依赖部署环境 |
| [0003](0003-platforms.md) | 保留原生与 Hermit 两条执行路径，使用上游内核 | 已采用 |
| [0004](0004-feature-selection.md) | 将内核特性与客体权限分开 | 已采用 |
| [0005](0005-flow-control.md) | 优先验证请求级来源标记和模拟出口 | 已采纳（M1 已实现，已接入 Network/Storage 运行时） |
| [0006](0006-abi-v2-buffers.md) | ABI v2 有界线性内存缓冲区协议 | 已采纳（原生、SDK 与 Hermit M5 均已实现并验证） |
| [0007](0007-delegation.md) | 可信侧能力委托与预算守恒（F04） | 已采纳（可信 Rust API 已实现并验证） |
| [0008](0008-abi-v3-http-gateway.md) | ABI v3 结构化请求/响应入口（受控 HTTP 网关） | 已采纳（原生运行时、SDK 与网关测试落地，Hermit 显式拒绝） |
| [0009](0009-identity-auth-clock-primitives.md) | Subject/RBAC 只读上下文、受控认证凭据与粗粒度时钟原语 | 已采纳（原生运行时、HTTP 网关认证门禁与 SDK 落地，Hermit 显式拒绝） |
| [0010](0010-declarative-data-primitive.md) | 声明式通用 Data 资源原语（零任意 SQL） | 已采纳（原生内存/SQLite 后端、CAS 与所有权隔离落地，Hermit 显式拒绝） |
| [0011](0011-host-rbac-and-field-projection.md) | 宿主强制 RBAC 门禁与 Data 字段级读投影 | 已采纳（HTTP 路由与 Data 集合角色门禁、宿主字段白名单投影落地，Hermit 显式拒绝） |
| [0012](0012-controlled-declassification-primitive.md) | 宿主受控信息流降级原语（Declassification） | 已采纳（声明式字段白名单投影发布与 M1 Network 降级标签联动落地，Hermit 显式拒绝） |
| [0013](0013-large-storage-and-write-rbac.md) | 大对象受控 Storage（>4 KiB）与宿主写/删角色门禁 | 已采纳（支持单对象最高 64 KiB、`write_roles` 角色门禁与 HTTP 网关持久化接入，Hermit 显式拒绝扩展项） |
| [0014](0014-declarative-atomic-data-transactions.md) | 声明式有界多记录原子事务原语（`aegis_data_tx`） | 已采纳（支持跨集合有界批次原子提交/回滚与 CAS/`if_match` 防超卖，Hermit 显式拒绝） |

新记录至少包含问题、状态、约束、已比较的选择、决定、负面影响、证据与重审条件。使用连续编号与描述性文件名。若涉及新增权限，写明默认行为和迁移影响。
