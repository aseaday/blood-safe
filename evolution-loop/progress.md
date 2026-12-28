# 自主迭代进度日志

## Iteration 0 — 初始化闭环与 0 号靶标锁定（2026-12-28）

- **目标**：建立基于 GitHub 开源 CMS/ERP 的自主迭代状态机、门禁脚本、安全护栏与首批原语缺口清单。
- **分支**：`iter/oss-driven-primitives`
- **已锁定靶标**：
  1. `01-realworld-cms`：`realworld-apps/realworld`（Conduit CMS API，已抓取官方 `openapi.yml` 与全部 13 个 `.hurl` 测试套件至 `evolution-loop/targets/01-realworld-cms/upstream/`）
  2. `02-ghost-cms-core`：`TryGhost/Ghost`（核心发布/字段 RBAC/信息流降级/大对象媒体/Webhook）
  3. `03-erp-inventory-invoice`：`inventree/InvenTree` + `crater-invoice-inc/crater`（库存原子事务/采销审批/开票收款）
- **受影响的信任边界/不变量**：本轮未改动可信底座源码，仅建立外部契约快照与自动化验证骨架。
- **首批识别原语缺口**：`GAP-001` ~ `GAP-008`（详见 `evolution-loop/gap-log.md`）。
- **下一轮（Iteration 1）最小任务**：攻克 `S1-01` / `GAP-001` — 设计并落地 **ABI v3 结构化请求/响应入口**（先写 ADR + 契约/安全测试，再更新 `policy.rs`/`abi.rs`/`runtime.rs`/`aegis-sdk.rs`/原生 IPC/Hermit 显式处理，并用 Blood 跑通首个结构化 HTTP 网关切片 `GET /api/tags`）。

## Iteration 1 — 攻克 `S1-01` / `GAP-001`：ABI v3 结构化 HTTP 网关原语与首个 Blood CMS 切片（2026-12-28）

- **目标**：解决 `GAP-001`，让 Aegis 支持声明式路由白名单 + 有界线性内存 Pull/Push 结构化 HTTP 请求/响应（ABI v3），并用 Blood 编译运行 RealWorld Conduit CMS 首个垂直切片（`GET /api/tags`）。
- **核心改动**：
  - 决策与契约文档：`docs/adr/0008-abi-v3-http-gateway.md`、`docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`
  - 原语与运行时：`Cargo.toml`（新增默认可选特性 `http`）、`src/policy.rs`（`capabilities.http` 与路由白名单/体积上限校验）、`src/http.rs`（`HttpRequest`/`HttpResponse`/`HttpExchange` 与零额外依赖可信 `HttpGatewayServer`）、`src/abi.rs`（ABI v3 `handle()->i32` + 强制 `memory` + 5 个 `aegis_http_*` 导入校验）、`src/runtime.rs`、`src/grant.rs`、`src/lib.rs`（`Grant::handle_http`）
  - 工具链与平台一致性：`src/bin/aegis-sdk.rs`（生成 `extern service Http` 与 `handle` 入口）、`src/bin/aegis-builder.rs`（Hermit 打包显式拒绝 `capabilities.http` + 单测）、`scripts/blood-build.sh`（ABI v2/v3 自动 `--export-memory`）
  - 安全与端到端测试：`tests/http_gateway.rs`（覆盖允许路由、未授权路由启动前 0 调用拒绝、超长载荷拒绝、缺 `memory`/错误入口/未授权导入/错误签名静态拒绝、恶意 Wasm 替换在 `respond` 后 trap/非零返回/重复提交/非法状态码/撤销后丢弃响应、SDK 生成与真实 TCP HTTP/1.1 网关端到端验证）
  - Target 1 Blood 业务切片：`evolution-loop/targets/01-realworld-cms/app/`（`manifest.yaml`、`lib.blood`、`aegis.blood`、`package.blood`）及 `evolution-loop/targets/01-realworld-cms/run-conformance.sh`
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化，ABI v1/v2 全部原有样例与 49 项测试不变。
  - 新增边界：可信宿主独占 TCP socket 与路由白名单判定，Wasm 不可接触 raw socket 或任意 Header；响应采用“暂存 + 返回 0 + 复查 `time_left()` 后交付”的 fail-closed 机制。
- **验证命令与结果**：
  - `./evolution-loop/scripts/loop-check.sh`：全部通过（`cargo fmt`、`cargo clippy --locked --all-targets -- -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `01-realworld-cms/run-conformance.sh` 真实 Blood 编译与 HTTP 端到端测试）
  - `cargo check --locked --no-default-features --lib`：通过
- **未运行项与限制**：未在 QEMU 上重跑 Hermit 镜像矩阵（Hermit 对 `capabilities.http` 显式拒绝）；`compute.isolate: true` 的独立工作进程 HTTP 通道留待后续需要隔离多进程网关时扩展。
- **下一轮（Iteration 2）最小任务**：推进 `S1-02`（攻克 `GAP-002` Subject/RBAC 上下文原语、`GAP-003` 受控密码哈希校验/令牌签发原语，以及必要的 `GAP-005` 受控时钟原语），为 RealWorld Conduit `/api/users`、`/api/users/login`、`/api/user` 奠定安全底座。

## Iteration 2 — 攻克 `GAP-002` / `GAP-003` / `GAP-005`：Subject/RBAC 只读上下文、受控认证凭据与粗粒度时钟（2026-12-28）

- **目标**：为 `S1-02`（RealWorld 认证与用户管理）补齐全部非存储类信任原语（主体/角色上下文、密码加盐哈希校验、角色受限会话令牌签发/网关验签与粗粒度时钟），并用 Blood 跑通 `GET /api/user` 认证链路。
- **核心改动**：
  - 决策与契约文档：`docs/adr/0009-identity-auth-clock-primitives.md`、`docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`
  - 新原语与策略：`src/clock.rs`（`ClockBackend`/`SystemClock`/`FixedClock`/`coarsen_ms`）、`src/identity.rs`（不可变 `SubjectContext`）、`src/secret.rs`（纯 Rust 租户隔离 PBKDF2-HMAC-SHA256 密码哈希/常量时间校验 + 租户/签发者/角色/TTL 绑定 HMAC-SHA256 令牌签发与验证）、`src/policy.rs`（`capabilities.identity`、`capabilities.clock`、`secrets.password_auth`/`token_issuers`、`http.routes[].auth`）
  - 运行时与网关：`src/abi.rs`、`src/grant.rs`、`src/runtime.rs`、`src/lib.rs`、`src/http.rs`（可信 `HttpGatewayServer` 路由认证门禁 `public`/`optional`/`required`，缺失或无效/跨租户令牌在实例化 Wasm 前直接 `401` 拒绝）
  - 工具链与平台一致性：`src/bin/aegis-sdk.rs`（生成 `extern service Identity`/`Clock` 及扩展 `Secret` 绑定，并保持既有样例服务顺序 100% 不变）、`src/bin/aegis-builder.rs`（Hermit 打包显式拒绝新增能力 + 单测）
  - 安全测试与 Blood 端到端验证：`tests/auth_primitives.rs`、`tests/http_gateway.rs`（扩展 `conduit_cms` 真实 Blood Wasm 测试覆盖 `GET /api/user` 无令牌 `401`、合法令牌 `200` 及 Blood 侧重新签发可验证令牌）、`evolution-loop/targets/01-realworld-cms/app/`
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化；原始密钥、pepper 与明文密码永不进入 Wasm 内存、错误字符串或审计日志；恶意 Wasm 无法签发超出 `allowed_roles` 白名单的高权角色；跨租户/过期/篡改/已撤销密钥的令牌在启动 Wasm 前即被宿主网关拦截；高分辨率时钟（`< 100 ms`）在 Manifest 解析期被拒绝。
- **验证命令与结果**：
  - `./evolution-loop/scripts/loop-check.sh`：全部通过（`cargo fmt`、`clippy -D warnings`、59 项 Rust 测试、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `01-realworld-cms/run-conformance.sh` Blood 端到端测试）
  - `cargo check --locked --no-default-features --lib`：通过
- **未运行项与限制**：`S1-02` 标为 `in_progress`（完整 `/api/users`、`/api/users/login`、`/api/user` 读写持久化依赖 `GAP-004` 通用声明式 Data 集合原语）；未重跑 QEMU Hermit 启动矩阵（Hermit Builder 已对新能力显式拒绝）。
- **下一轮（Iteration 3）最小任务**：攻克 `GAP-004` — 设计并落地 **声明式通用 Data 资源原语**（支持 Manifest 声明资源集合、唯一约束/索引过滤与参数化 SQLite/内存执行，绝不开放任意 SQL），并驱动 `S1-02` 通过全部 `auth.hurl` 与 `errors_auth.hurl` 契约用例。
