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

## Iteration 3 — 攻克 `GAP-004`：声明式通用 Data 资源原语（内存 + 参数化 SQLite，零任意 SQL）（2026-12-28）

- **目标**：解决 `GAP-004`，在不暴露任何原始 SQL 的前提下为 CMS/ERP 业务提供声明式多集合 CRUD、唯一约束、白名单过滤分页、宿主强制 `owner_scoped` 所有权隔离与 CAS 乐观锁，并在 Blood `conduit_cms` 中端到端实测持久化用户读取。
- **核心改动**：
  - 决策与契约文档：`docs/adr/0010-declarative-data-primitive.md`、`docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`
  - 新原语与双后端：`Cargo.toml`（新增默认可选特性 `data`，零新增第三方 crate）、`src/data.rs`（`DataBackend`、`MemoryDataBackend`、`SqliteDataBackend`（`PRAGMA trusted_schema = OFF; synchronous = FULL;` + 严格参数化 SQL）、唯一约束、CAS 版本号、`owner_scoped` 校验、白名单过滤分页）
  - 策略、ABI、运行时与网关：`src/policy.rs`（`capabilities.data`）、`src/abi.rs`（5 个条件导入 `aegis_data_get`/`insert`/`update`/`delete`/`query`）、`src/grant.rs`（预算扣减、撤销复查、M1 `TenantData` 污点传播）、`src/runtime.rs`、`src/lib.rs`、`src/http.rs`（`HttpGatewayServer::with_data`）
  - 工具链与平台一致性：`src/bin/aegis-sdk.rs`（合并生成 `extern service Data` 且保持既有 `orders`/`commerce` 字节不变）、`src/bin/aegis-builder.rs`（Hermit 打包显式拒绝 `capabilities.data` + 单测）
  - 安全测试与 Blood 接入：`tests/data_primitive.rs`、`tests/http_gateway.rs`、`evolution-loop/targets/01-realworld-cms/app/`（`GET /api/user` 通过 `Data.get(b"users", ...)` 真实读取宿主持久化记录并在 Blood 侧解析组装 JSON 响应）
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化；绝不开放任意 SQL；未授权集合/操作/过滤字段在进入后端前即拒绝（后端访问计数为 0）；`owner_scoped` 集合由宿主自动绑定 `SubjectContext`，即使替换成恶意 Wasm 也无法删改他人记录；读取/查询操作自动打上 M1 `TenantData` 污点，阻止经未批准 `Network` 外发。
- **验证命令与结果**：
  - `./evolution-loop/scripts/loop-check.sh`：全部通过（`cargo fmt`、`clippy -D warnings`、63 项 Rust 测试、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `01-realworld-cms/run-conformance.sh` Blood 端到端测试）
  - `cargo check --locked --no-default-features --lib`：通过
- **未运行项与限制**：`S1-02` 所需的全部 4 个基础设施原语（`GAP-001`/`002`/`003`/`004`/`005`）现已全部就绪，待下轮用 Blood 写完完整注册/登录/更新业务逻辑与全量 `auth.hurl` / `errors_auth.hurl` 契约验证；未重跑 QEMU Hermit 矩阵（Hermit Builder 已对 `capabilities.data` 显式拒绝）。
- **下一轮（Iteration 4）最小任务**：用 Blood 实现完整的 RealWorld Conduit `POST /api/users`、`POST /api/users/login`、`GET /api/user`、`PUT /api/user`（含可复用 Blood JSON 解析/校验模块与 NIST 800-63B 密码长度规则、空串转 null 规范化），并用官方 `auth.hurl` 与 `errors_auth.hurl` 全量黑盒契约测试验收通过 `S1-02`。

## Iteration 4 — 完成 `S1-02`：纯 Blood 实现 RealWorld 认证与用户接口并通过官方 `auth.hurl` / `errors_auth.hurl`（2026-12-28）

- **目标**：在不改动可信原语底座的前提下，验证 Iteration 1–3 沉淀的 `Http`/`Identity`/`Clock`/`Secret`/`Data` 原语足以纯 Blood 100% 复现 RealWorld Conduit 用户注册、登录、当前用户读取与更新接口，并通过未修改的官方 Hurl 契约套件验收 `S1-02`。
- **核心改动**：
  - 纯 Blood 业务模块与清单：`evolution-loop/targets/01-realworld-cms/app/json.blood`（可复用无依赖 JSON 字段提取/三态缺失与 `null` 判定、转义序列化、邮箱校验、Data 过滤器构造及 Blood 单测）、`evolution-loop/targets/01-realworld-cms/app/auth.blood`（`POST /api/users`、`POST /api/users/login`、`GET /api/user`、`PUT /api/user`，含由加盐哈希派生的稳定不可变用户 ID `u_<salt>`、NIST 800-63B 密码长度规则、`bio`/`image` 空串归一化为 `null`、用户名/邮箱唯一性冲突返回 `409`）、`evolution-loop/targets/01-realworld-cms/app/lib.blood`（路由分发）、`evolution-loop/targets/01-realworld-cms/app/manifest.yaml`（声明 5 条 HTTP 路由与预算上限，未扩大信任边界）
  - 黑盒契约测试运行器与本地网关：`examples/conduit_gateway.rs`（基于可信 `HttpGatewayServer` + `SqliteDataBackend`/`MemoryDataBackend` + `MemorySecretBackend` + `SystemClock` 的零额外依赖本地网关）、`evolution-loop/scripts/hurl_runner.py`（零外部依赖 Python 3 Hurl 执行器，直接运行未修改的上游 `.hurl` 契约文件）、`evolution-loop/targets/01-realworld-cms/run-conformance.sh`（串接 Blood 构建、嵌入式端到端测试、SQLite 持久化网关与上游 `auth.hurl` + `errors_auth.hurl` 契约验收）
- **受影响的信任边界与不变量**：
  - 本轮**零底座原语修改**，完全复用了既有 Aegis 信任原语；密码加盐哈希/常量时间校验、会话令牌签发与网关预置 `401` 鉴权、租户隔离和唯一性约束均在可信宿主侧强制执行，Wasm 仅包含纯业务逻辑，未触及任何原始密钥、原始 SQL 或原始 socket。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh`：全部通过（`cargo fmt`、`clippy --all-targets -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `01-realworld-cms/run-conformance.sh`）
  - 上游未修改 Hurl 契约套件（基于真实 Blood 编译 `conduit_cms.wasm` + SQLite 持久化）：
    - `auth.hurl`：**PASS（20/20 requests）**
    - `errors_auth.hurl`：**PASS（23/23 requests）**
- **未运行项与限制**：尚未在 QEMU 上重跑 Hermit 镜像矩阵（本轮未修改底座/Hermit 代码）。
- **下一轮（Iteration 5）最小任务**：攻克 `S1-03` — 实现 RealWorld Profiles 与关注/取关接口（`GET /api/profiles/{username}`、`POST /api/profiles/{username}/follow`、`DELETE /api/profiles/{username}/follow`），并验证动态路径参数路由匹配与 `follows` 集合在 `Http` + `Data` 原语下是否暴露真实底座缺口；最终跑通上游未修改 `profiles.hurl` 与 `errors_profiles.hurl` 100%。

## Iteration 5 — 完成 `S1-03`：纯 Blood 实现 RealWorld Profiles 与关注/取关接口并通过 `profiles.hurl` / `errors_profiles.hurl`（2026-12-28）

- **目标**：在不改动可信原语底座的前提下，验证已有 `Http` 动态路径参数路由（`{username}` + `auth: optional|required`）与 `Data` 宿主强制 `owner_scoped: true` 集合足以纯 Blood 实现 RealWorld Profiles 与关注/取关功能，并通过上游未修改 `profiles.hurl`、`errors_profiles.hurl` 与跨用户恶意 Wasm 替换回归测试。
- **核心改动**：
  - 纯 Blood 业务与清单：`evolution-loop/targets/01-realworld-cms/app/manifest.yaml`（新增 `GET /api/profiles/{username}` (`optional`)、`POST/DELETE /api/profiles/{username}/follow` (`required`) 及 `owner_scoped: true` 的 `follows` 集合）、`aegis.blood` & `package.blood`（通过 `aegis-sdk generate` 生成至临时目录比对后同步新增 `aegis_data_delete`）、`json.blood`（新增支持 `%XX` 解码与斜杠拒收的 `extract_path_param` 路径参数解析器及单测）、`profiles.blood`（实现 `handle_get_profile`、`handle_follow_profile`、`handle_unfollow_profile`、`is_following` 及单测）、`lib.blood`（挂载动态路径分发）
  - 契约与安全回归：`evolution-loop/targets/01-realworld-cms/run-conformance.sh`（追加上游未修改 `profiles.hurl` 与 `errors_profiles.hurl`）、`tests/http_gateway.rs`（新增 `conduit_follows_owner_scoped_blocks_malicious_wasm_cross_user_delete`，在真实 `conduit_cms` 清单下覆盖：允许写入、无令牌/伪造令牌在启动 Wasm 前 `401` 拒绝、恶意 Wasm 伪装成 Bob 企图删除 Alice 的关注记录被宿主返回 `-3` 拒绝且宿主 `DataBackend` 实测 Alice 记录完好）
- **受影响的信任边界与不变量**：
  - 本轮**零底座原语修改**，完全复用了既有 `Http` + `Identity` + `Data` 原语；`follows` 集合开启 `owner_scoped: true`，由宿主自动绑定 `SubjectContext` 并在删除时校验所有权，防止恶意 Wasm 篡改他人关注关系。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh`：全部通过（`cargo fmt`、`clippy --all-targets -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `conduit_cms` 5/5 Blood 单测 + `01-realworld-cms/run-conformance.sh`）
  - 上游未修改 Hurl 契约套件（SQLite 持久化）：
    - `auth.hurl`：**PASS（20/20 requests）**
    - `errors_auth.hurl`：**PASS（23/23 requests）**
    - `profiles.hurl`：**PASS（7/7 requests）**
    - `errors_profiles.hurl`：**PASS（6/6 requests）**
- **未运行项与限制**：本轮未修改内核与底座源码，未在 QEMU 上重跑 Hermit 镜像矩阵。
- **下一轮（Iteration 6）最小任务**：攻克 `S1-04` — 实现 RealWorld Articles CRUD 与作者所有权授权（`POST /api/articles`、`GET/PUT/DELETE /api/articles/{slug}`，含纯 Blood slug 生成、ISO-8601 UTC 时间戳格式化基于 `Clock.now_ms`、`owner_scoped: true` 的 `articles` 集合），跑通上游未修改 `articles.hurl`、`errors_articles.hurl` 与 `errors_authorization.hurl`（并先检查 `errors_authorization.hurl` 是否依赖评论接口，如依赖则在 `S1-04` 明确拆分或一起闭环）。

## Iteration 6 — 完成 `S1-04`：加固 HTTP 路由特异性防遮蔽 + 纯 Blood 实现 RealWorld Articles CRUD 与分页列表（2026-12-28）

- **目标**：实现 RealWorld Conduit 文章增删改查与按作者/标签/分页列表接口，并在接入 `/api/articles/feed`（`required`）与 `/api/articles/{slug}`（`optional`）共存时消除底座路由匹配顺序依赖，跑通 `articles.hurl`、`errors_articles.hurl` 与 `pagination.hurl`。
- **核心改动**：
  - **可信底座安全加固（HTTP 路由特异性优先级）**：
    - `src/policy.rs`：为 `HttpRoutePolicy` 新增 `literal_segments()`，将 `Manifest::http_route_policy` 由先声明先匹配改为**字面段更多者严格优先**，确保参数路由（如 `/api/articles/{slug}`, `optional`）无论写在清单何处都绝不会遮蔽静态路由（如 `/api/articles/feed`, `required`）而造成鉴权降级。
    - `docs/05-manifest-spec.md`：同步记录 HTTP 路由特异性优先规则。
  - **纯 Blood 业务实现**：
    - `evolution-loop/targets/01-realworld-cms/app/manifest.yaml`：新增 8 条文章相关路由及 `owner_scoped: true` 的 `articles` 集合（`filter_fields: [author_id, tag_list]`），调高请求/响应/记录缓冲至 16–32 KiB 区间（仍低于 64 KiB 硬上限）。
    - `evolution-loop/targets/01-realworld-cms/app/time.blood`：纯整数算法实现 UTC ISO-8601 时间戳格式化（`YYYY-MM-DDTHH:MM:SS.SSSZ`）与十进制编解码及单测。
    - `evolution-loop/targets/01-realworld-cms/app/json.blood`：新增 `json_get_i64`、`json_get_str_array`（三态区分数组 / `null` / 缺失 / 非法）、`json_find_obj_start`/`end`、`query_get_param`、`slugify_title` 与单测。
    - `evolution-loop/targets/01-realworld-cms/app/articles.blood` & `lib.blood`：实现 `POST/GET /api/articles`、`GET/PUT/DELETE /api/articles/{slug}`（含重名标题自动后缀去重 slug、保持 `Clock` 粗粒度前提下的单调 `updated_at_ms`、`PUT` 保留或清空 `tagList` / 拒绝 `null`、列表 9 字段省略 `body` 与单篇 10 字段包含 `body`、宿主 `owner_scoped` `-3` 映射为 `403`）及 `feed`/`favorite` 前置路由。
  - **安全与契约测试**：
    - `tests/http_gateway.rs`：新增 `http_route_specificity_prevents_param_route_shadowing_required_auth`（故意把 `{slug}` 写在 `feed` 前，实测未认证 `/api/articles/feed` 在启动 Wasm 前 `401` 拒绝、`/api/articles/other-slug` 允许、`feed` 携令牌允许）与 `conduit_articles_owner_scoped_blocks_malicious_wasm_cross_user_mutation`（恶意 Wasm 替换在 Bob 合法会话下尝试篡改和删除 Alice 的文章，宿主均返回 `-3` 且宿主后端实测原文章标题与记录完好）。
    - `evolution-loop/targets/01-realworld-cms/run-conformance.sh`：追加上游未修改 `articles.hurl`、`errors_articles.hurl`、`pagination.hurl`。
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化；通过路由特异性优先级消除一类潜在的“清单顺序导致的鉴权降级”风险；`articles` 集合由宿主强制 `owner_scoped: true`，恶意 Wasm 替换亦无法跨用户改删文章。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib`：**ALL CHECKS PASSED**（含 8/8 Blood 单测、`orders`/`compute`/`commerce` 回归、全量 Rust 测试与 `--no-default-features` 检查）
  - 上游未修改 Hurl 契约套件（累计 **7/13 套件、100/100 请求** 100% 通过，SQLite 持久化）：
    - `auth.hurl`（20）、`errors_auth.hurl`（23）、`profiles.hurl`（7）、`errors_profiles.hurl`（6）、`articles.hurl`（17）、`errors_articles.hurl`（20）、`pagination.hurl`（7）— 全部 **PASS**。
- **未运行项与限制**：`errors_authorization.hurl` 同时包含文章与评论 403 测试，因此完整文件验收放在 `S1-06`（文章部分 403 与恶意 Wasm 所有权隔离已在本轮 Rust 测试中端到端验证）；未在 QEMU 重跑 Hermit 启动矩阵。
- **下一轮（Iteration 7）最小任务**：攻克 `S1-05` — 用纯 Blood 实现真实 `GET /api/articles/feed`（按当前用户关注列表聚合最新文章并支持分页）与 `GET /api/tags`（从真实持久化文章中汇总去重标签列表），跑通上游未修改 `feed.hurl`、`pagination.hurl` 与 `tags.hurl` 100%。

## Iteration 7 — 完成 `S1-05`：纯 Blood 实现 RealWorld Feed 关注流与 Tags 汇总接口并通过 `feed.hurl` / `tags.hurl`（2026-12-28）

- **目标**：在不改动可信原语底座的前提下，纯用 Blood 实现基于当前用户关注关系的文章订阅流 `GET /api/articles/feed`（含分页与 `articlesCount`）以及从持久化文章汇总去重标签的 `GET /api/tags`，跑通未修改的上游 `feed.hurl`、`pagination.hurl` 与 `tags.hurl`。
- **核心改动**：
  - 纯 Blood 业务实现：`evolution-loop/targets/01-realworld-cms/app/articles.blood`（新增 `follow_list_contains`、`json_str_list_contains_quoted`、`collect_unique_tags`、完整 `handle_articles_feed`（先查 `follows` 再在 Blood 内存过滤最新文章并分页，避免按文章逐条 N+1 宿主调用）与真实 `handle_get_tags`，并新增 2 个 Blood 单测覆盖精确去重防子串误判与关注列表匹配）、`evolution-loop/targets/01-realworld-cms/app/lib.blood`（将 `GET /api/tags` 接入 `handle_get_tags`）
  - 契约回归：`evolution-loop/targets/01-realworld-cms/run-conformance.sh`（追加上游未修改 `feed.hurl` 与 `tags.hurl`）
- **受影响的信任边界与不变量**：
  - 本轮**零底座原语与清单修改**，信任边界与 ABI 契约零扩张；`GET /api/articles/feed` 继续受宿主 `auth: required` 与路由特异性优先级保护。
- **验证命令与结果**：
  - `./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**（`cargo fmt`、`clippy -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归 + `conduit_cms` 10/10 Blood 单测 + `01-realworld-cms/run-conformance.sh`）
  - 上游未修改 Hurl 契约套件（累计 **9/13 套件、116/116 请求** 100% 通过，SQLite 持久化）：
    - 新增 `feed.hurl`：**PASS（12/12）**
    - 新增 `tags.hurl`：**PASS（4/4）**
    - 既有 `auth.hurl`（20）、`errors_auth.hurl`（23）、`profiles.hurl`（7）、`errors_profiles.hurl`（6）、`articles.hurl`（17）、`errors_articles.hurl`（20）、`pagination.hurl`（7）— 全部 **PASS**。
- **未运行项与限制**：本轮未修改底座/内核源码，未在 QEMU 重跑 Hermit 镜像矩阵。
- **下一轮（Iteration 8）最小任务**：攻克 `S1-06` — 实现 RealWorld Comments（`POST/GET /api/articles/{slug}/comments`、`DELETE /api/articles/{slug}/comments/{id}`，含整数自增评论 ID 与 `owner_scoped: true` 评论所有权隔离）与 Favorites（`POST/DELETE /api/articles/{slug}/favorite`、`?favorited=` 过滤、文章 `favorited` / `favoritesCount` 实时计算），跑通剩余 4 个未修改上游 Hurl 套件（`comments.hurl`、`errors_comments.hurl`、`favorites.hurl`、`errors_authorization.hurl`），实现 Target 1 全量 13/13 Hurl 套件 100% 绿灯！

## Iteration 8 — 完成 `S1-06` & `S1-07`：Target 1（RealWorld Conduit CMS）全量 13/13 官方 Hurl 套件 100% 通过，自动切换至 Target 2（Ghost CMS Core）（2026-12-28）

- **目标**：纯用 Blood 完成 RealWorld Comments 与 Favorites 全套接口，跑通剩余全部 4 个未修改上游 Hurl 套件（`comments.hurl`、`errors_comments.hurl`、`favorites.hurl`、`errors_authorization.hurl`），并补充 `comments`/`favorites` 宿主强制 `owner_scoped` 恶意 Wasm 替换测试，完成 Target 1（`01-realworld-cms`）全部 7 个切片与 13/13 官方契约验收。
- **核心改动**：
  - **纯 Blood 业务与清单元数据**：
    - `evolution-loop/targets/01-realworld-cms/app/manifest.yaml`：新增 3 条评论路由及两个 `owner_scoped: true` 集合（`comments`、`favorites`），ABI 导入零扩张。
    - `evolution-loop/targets/01-realworld-cms/app/json.blood`：新增两段动态路径参数解析函数 `extract_two_path_params`（支持 `/api/articles/{slug}/comments/{id}`）。
    - `evolution-loop/targets/01-realworld-cms/app/comments.blood`：实现 `POST/DELETE /api/articles/{slug}/favorite`（独立 `owner_scoped` `favorites` 集合，收藏他人文章无需文章写权限且实时统计 `favorited` / `favoritesCount`）、`POST/GET /api/articles/{slug}/comments`（单调正整数评论 ID）、`DELETE /api/articles/{slug}/comments/{id}`（宿主 `owner_scoped` `-3` 映射为 `403`）及 Blood 单测。
    - `evolution-loop/targets/01-realworld-cms/app/articles.blood` & `lib.blood`：接入实时 `article_favorite_stats`、`GET /api/articles?favorited=<username>` 过滤及完整评论/收藏路由分发。
  - **全量契约与安全回归**：
    - `evolution-loop/targets/01-realworld-cms/run-conformance.sh`：接入全部 **13/13** 个未修改上游 RealWorld `.hurl` 文件（共 **157 个 HTTP 请求**）。
    - `tests/http_gateway.rs`：新增 `conduit_comments_and_favorites_owner_scoped_blocks_malicious_wasm`，在真实 `conduit_cms` 清单下实测 Bob 会话的恶意 Wasm 无法删除 Alice 的评论或收藏（宿主返回 `-3` 且宿主 `DataBackend` 中记录均完好）。
- **里程碑总结（Target 1 `01-realworld-cms` Completed）**：
  - 在 8 轮迭代中以真实开源项目 `realworld-apps/realworld` 驱动沉淀了 **ADR 0008 / 0009 / 0010**（ABI v3 HTTP 网关与路由特异性防遮蔽、Subject/RBAC 只读身份与网关预鉴权、租户隔离密码 KDF 与角色受限 Token 签发、粗粒度时钟、声明式参数化 SQLite/内存 Data 集合与宿主强制 `owner_scoped` 所有权隔离），零 WASI、零原始 SQL、零原始密钥暴露、零原始 Socket，全量保持 `I01–I07` 与 `F01–F04` 零退化。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib`：**ALL CHECKS PASSED**（含 11/11 Blood 单测、`orders`/`compute`/`commerce` 回归、全量 Rust 安全与集成测试）。
  - 上游未修改 RealWorld Hurl 全套（SQLite 持久化）：**13/13 套件、157/157 请求 100% PASS**（`auth`, `errors_auth`, `profiles`, `errors_profiles`, `articles`, `errors_articles`, `pagination`, `feed`, `tags`, `comments`, `errors_comments`, `favorites`, `errors_authorization`）。
- **未运行项与限制**：本轮未改动内核源码，未在 QEMU 重跑 Hermit 镜像矩阵。
- **下一轮（Iteration 9）最小任务**：正式启动 **Target 2（`02-ghost-cms-core` — `TryGhost/Ghost`）** 的 `S2-01` — 从 GitHub 拉取 `TryGhost/Ghost` 上游 Content API / Admin API 规范与测试契约至 `evolution-loop/targets/02-ghost-cms-core/upstream/`，梳理字段级 RBAC（Draft vs Published）、受控信息流降级（`GAP-006`）、大对象媒体存储（`GAP-007`）与发布 Webhook 契约并冻结黑盒验收用例。

## Iteration 9 — 完成 `S2-01`：拉取 `TryGhost/Ghost` 上游 API 规范、冻结 4 套黑盒契约测试并登记 `GAP-009`（2026-12-28）

- **目标**：锁定 Target 2（`TryGhost/Ghost`）真实上游 Content/Admin API 规范快照，围绕 Ghost 核心安全场景（Admin vs Public RBAC、草稿到发布受控降级、>4 KiB 大对象媒体存储、发布 Webhook 信息流门禁）冻结黑盒 Hurl 契约套件，并精确识别驱动 Aegis 原语演进的新缺口。
- **核心改动**：
  - **上游规范快照**：通过 `gh api` 从 `TryGhost/Ghost`（固定 SHA `9d08eef4b21182f9b7fbfd75eb98a2151222dacc`）拉取 10 份核心上游规范文件至 `evolution-loop/targets/02-ghost-cms-core/upstream/`（`UPSTREAM_SHA`、`routes/{admin,content}-routes.js`、`endpoints/{posts,posts-public,tags,tags-public,members,media,webhooks}.js`、`mappers/posts.js`）。
  - **冻结黑盒契约套件与映射文档**：
    - `evolution-loop/targets/02-ghost-cms-core/README.md`
    - `evolution-loop/targets/02-ghost-cms-core/conformance/01_rbac_and_draft_isolation.hurl`（`S2-02`）
    - `evolution-loop/targets/02-ghost-cms-core/conformance/02_declassify_publish.hurl`（`S2-03`）
    - `evolution-loop/targets/02-ghost-cms-core/conformance/03_media_storage.hurl`（`S2-04`）
    - `evolution-loop/targets/02-ghost-cms-core/conformance/04_publish_webhook.hurl`（`S2-05`）
  - **测试运行器与原语缺口清单**：
    - `evolution-loop/scripts/hurl_runner.py`：新增可重复 `--var key=value` 参数支持（向后兼容 Target 1 全部 13 套件），便于向 Ghost 契约注入多角色令牌与大对象载荷。
    - `evolution-loop/gap-log.md`：新登记 **`GAP-009`**（HTTP 路由 `required_roles` 门禁 + Data 集合 `allowed_roles` 与宿主字段白名单投影 `readable_fields`），并基于 Ghost 上游代码细化 `GAP-006`（Declassification）与 `GAP-007`（>4 KiB 大对象 Storage）。
- **受影响的信任边界与不变量**：本轮未修改可信底座 Rust 源码，保持 `I01–I07`、`F01–F04` 及 Target 1 全量 13/13 Hurl 契约零退化。
- **验证命令与结果**：
  - 4 份新冻结 Ghost `.hurl` 契约文件经 `hurl_runner.parse_hurl` 全部解析通过。
  - `./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**（`cargo fmt`、`clippy -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归 + Target 1 全量 13/13 Hurl 套件）。
- **未运行项与限制**：Target 2 业务与新原语尚未实现（从下一轮起逐个攻克 `GAP-009` -> `GAP-006` -> `GAP-007`）。
- **下一轮（Iteration 10）最小任务**：攻克 **`GAP-009` + `S2-02`** — 设计并落地 **ADR 0011（宿主强制 RBAC 门禁与 Data 字段级读投影）**：扩展 `capabilities.http.routes[].required_roles`（网关在启动 Wasm 前直接 `403 {"errors":{"role":["forbidden"]}}`）、`capabilities.data.collections[].allowed_roles` 与 `readable_fields`（宿主在将记录写入 Wasm 线性内存前强制剥离私密字段），补齐允许/拒绝/恶意 Wasm 替换三类宿主实测用例与 Hermit Builder 检查，并用纯 Blood 实现 Ghost Core `S2-02` 跑通 `01_rbac_and_draft_isolation.hurl`！

## Iteration 10 — 攻克 `GAP-009` + 完成 `S2-02`：宿主强制 RBAC 门禁、Data 字段级读投影（ADR 0011）与 Ghost Core 首个 Blood 切片（2026-12-28）

- **目标**：解决由 `TryGhost/Ghost` Admin API vs Public Content API 驱动的 `GAP-009`，在可信宿主落地 HTTP 路由角色门禁、Data 集合角色门禁与字段级读白名单投影（含反过滤侧信道约束），并用纯 Blood 实现 Ghost Core `S2-02` 跑通冻结契约 `01_rbac_and_draft_isolation.hurl`。
- **核心改动**：
  - **决策与契约文档**：`docs/adr/0011-host-rbac-and-field-projection.md`、`docs/adr/README.md`、`docs/05-manifest-spec.md`。
  - **Aegis 原语演进（零 ABI 破坏）**：
    - `src/policy.rs`：扩展 `HttpRoutePolicy.required_roles`（解析期强制 `auth: required`）与 `DataCollectionPolicy.{allowed_roles, readable_fields}`（解析期强制反侧信道约束：`readable_fields` 非空时 `filter_fields` 必须为其子集）。
    - `src/http.rs` & `src/lib.rs`：`HttpGatewayServer::serve_one()` 与直调 `Grant::handle_http()` 均在启动 Wasm 前校验 `required_roles`，未命中角色直接返回 `403 {"errors":{"role":["forbidden"]}}` 且 0 次 Wasm 执行。
    - `src/data.rs` & `src/grant.rs`：新增 `project_json_object_bytes` / `project_json_array_bytes`；`Grant::data_{get,insert,update,delete,query}` 在进入后端前校验 `allows_subject()`（拒绝时后端访问计数为 0）；`data_get` / `data_query` 在写回 Wasm 线性内存前剥离所有不在 `readable_fields` 内的私密字段。
  - **安全测试（允许 + 拒绝 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/rbac_projection.rs`（4 项测试）：覆盖清单校验与反侧信道规则、网关 `401`/`403`/`200` 及 0 Wasm 执行、恶意 Wasm 跨角色偷读 `draft_posts`（实测 `MemoryDataBackend::access_count()` 增量 0）、恶意 Wasm 原始转储 `published_posts` 实测私密字段 `internal_notes`/`mobiledoc` 已被宿主彻底剥离。
  - **Target 2 Ghost CMS Core Blood 实现与契约回归**：
    - `evolution-loop/targets/02-ghost-cms-core/app/`（`manifest.yaml`、`aegis.blood`、`package.blood`、`util.blood`、`lib.blood`）
    - `examples/ghost_gateway.rs` & `evolution-loop/targets/02-ghost-cms-core/run-conformance.sh`（自动接入 `loop-check.sh` 回归）。
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化，ABI v1/v2/v3 全量向后兼容；Hermit Builder 继续显式拒绝 `capabilities.http`/`data`。
  - 新增宿主防线：即使替换成任意恶意 Wasm，低权/匿名会话也无法触发管理员路由或触达 `draft_posts`/`members` 后端，且 `readable_fields` 在宿主侧物理裁剪掉隐藏字段。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib`：**ALL CHECKS PASSED**（含 `tests/rbac_projection.rs` 4/4、全量 Rust 测试、`orders`/`compute`/`commerce` 回归、Target 1 全量 13/13 Hurl 套件、`ghost_cms` 2/2 Blood 单测及 Target 2 `01_rbac_and_draft_isolation.hurl` 9/9 请求通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（Hermit Builder 已对 `capabilities.http`/`data` 显式拒绝）。
- **下一轮（Iteration 11）最小任务**：攻克 **`GAP-006` + `S2-03` + `S2-05`**（或先攻克 `GAP-006` 宿主受控信息流降级原语 ADR 0012 并打通 `S2-03` 草稿发布 `02_declassify_publish.hurl`，随后在 `S2-05` 串联 `Network` Webhook 污点门禁）— 设计并落地 `capabilities.flow.declassifications` 与 `aegis_data_declassify` 原语，确保只有经宿主字段白名单投影并降级的记录才能写入 `published_posts` 并获得 `FlowSource::Declassified` 标签。

## Iteration 11 — 攻克 `GAP-006` + 完成 `S2-03`：受控信息流降级原语（ADR 0012）与 Ghost 草稿发布/标签契约（2026-12-28）

- **目标**：解决由 `TryGhost/Ghost` 草稿发布投影与 Webhook 污点控制驱动的 `GAP-006`，在可信宿主落地受控信息流降级原语（`capabilities.data.declassifications` + `aegis_data_declassify` + `FlowSourceSpec::Declassified`），并用纯 Blood 实现 Ghost Core `S2-03`（`PUT /ghost/api/admin/posts/{id}` 发布与 `GET /ghost/api/content/tags` 聚合）跑通冻结契约 `02_declassify_publish.hurl`。
- **核心改动**：
  - **决策与契约文档**：新增 `docs/adr/0012-controlled-declassification-primitive.md`，同步更新 `docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`。
  - **Aegis 原语演进（策略 / ABI / 运行时 / SDK / Builder）**：
    - `src/policy.rs`：新增 `DataDeclassificationPolicy`（`name`、`from_collection != to_collection`、已声明集合校验、`allowed_fields ⊆ to_collection.readable_fields`、`required_roles`）与 `FlowSourceSpec::Declassified(String)`（自定义 fail-closed 反序列化支持 `{declassified: <rule>}` 与 `declassified:<rule>`，解析期交叉校验引用规则已声明），扩展 `NetworkOperationPolicy::allows_source` 精确匹配 `(tenant, rule)`。
    - `src/data.rs` & `src/grant.rs`：新增 `format_utc_iso8601_ms` 与 `Grant::data_declassify(rule, id)` — 在进入后端前校验规则与双集合 RBAC（拒绝时 0 后端访问），宿主直读源记录、按粗粒度 `Clock` 注入 `published_at`、严格裁剪 `allowed_fields` 后直接 upsert 至客体只读 `to_collection`，并**单调附加** `FlowSource::Declassified`（绝不清除既有 `TenantData`/`SecretDerived` 污点）。
    - `src/abi.rs`、`src/runtime.rs`、`src/lib.rs`、`src/bin/aegis-sdk.rs`：新增可选导入 `aegis_data_declassify`（`(i32,i32,i32,i32,i32,i32)->i32`，仅当清单声明 `declassifications` 时授权并生成 `Data.declassify`）；`src/bin/aegis-builder.rs` 补齐 Hermit 显式拒绝 `data.declassifications` 的单测。
  - **安全测试（允许 + 拒绝 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/declassification.rs`（5 项测试）：覆盖清单校验与交叉规则拒绝、未授权/错误签名导入拒绝、合法管理员发布投影 + `published_at` 注入 + `FlowSource::Declassified` 出网 Webhook 放行（宿主 `MemoryDataBackend` / `MemoryNetworkBackend` 实测）、匿名/`member`/未知规则拒绝且 0 后端访问、恶意 Wasm 污点洗白攻击（读 `members` 后调 `declassify` 再试图外发 -> M1 硬阻断 0 次出网）及恶意 Wasm 直接绕过写 `published_posts` 攻击（0 写入）。
  - **Target 2 Ghost CMS Core `S2-03` 纯 Blood 实现**：
    - `evolution-loop/targets/02-ghost-cms-core/app/{manifest.yaml,aegis.blood,package.blood,util.blood,lib.blood}`：声明 `publish_post` 降级规则并重新生成同步 SDK；`lib.blood` 的 `PUT /ghost/api/admin/posts/{id}` 仅调用 `Data.declassify("publish_post", id)`（零 `draft_posts` 读取，为 `S2-05` 发布 Webhook 保留干净降级污点），`GET /ghost/api/content/tags` 从 `published_posts` 去重聚合公开标签（附 Blood 单测）。
    - `evolution-loop/targets/02-ghost-cms-core/run-conformance.sh`：接入 `01_rbac_and_draft_isolation.hurl` + `02_declassify_publish.hurl`。
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化，ABI v1/v2/v3 向后兼容；Hermit Builder 显式拒绝 `data.declassifications`。
  - 新增宿主受控降级边界：客体对 `published_posts` 保持只读，只能经宿主白名单投影晋升；且降级从不清除高密污点，彻底杜绝污点洗白。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib && cargo fmt --manifest-path platform/hermit/Cargo.toml --check`：**ALL CHECKS PASSED**（含 `tests/declassification.rs` 5/5、`aegis-builder` 4/4、`tests/rbac_projection.rs` 4/4、全量 Rust 测试、`orders`/`compute`/`commerce` 回归、Target 1 全量 13/13 Hurl / 157 请求、`ghost_cms` 2/2 Blood 单测及 Target 2 `01_rbac_and_draft_isolation.hurl` 9/9 + `02_declassify_publish.hurl` 5/5 全部通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（Hermit Builder 已对 `capabilities.http`/`data`/`declassifications` 显式拒绝）；`HttpGatewayServer` 尚未挂载 `NetworkBackend`（将在 `S2-05` 接入）。
- **下一轮（Iteration 12）最小任务**：攻克 **`GAP-007` + `S2-04`（大对象媒体 Storage >4 KiB）** — 扩展 `capabilities.storage` 与宿主存储 ABI 支持 >4 KiB（如最大 64 KiB）大对象读写与租户原子配额（保留 `TenantStorage` M1 来源标签与 Hermit 显式拒绝，必要时写 ADR 0013），补齐允许/拒绝/超配额/恶意 Wasm 替换宿主实测，并在纯 Blood Ghost Core 中实现 `POST /ghost/api/admin/media/upload` 与 `GET /content/media/{key}` 跑通 `03_media_storage.hurl`。

## Iteration 12 — 攻克 `GAP-007` + 完成 `S2-04`：大对象受控 Storage（>4 KiB）与写/删 RBAC（ADR 0013）及 Ghost 媒体契约（2026-12-28）

- **目标**：解决由 `TryGhost/Ghost` 媒体上传/公开读取/删除场景驱动的 `GAP-007`，在不破坏 ABI v2/v3 签名的前提下将 `capabilities.storage.max_object_bytes` 有界上限提升至 64 KiB、新增宿主强制 `write_roles` 写/删角色门禁并接入 `HttpGatewayServer`，再用纯 Blood 实现 Ghost Core `S2-04` 跑通冻结契约 `03_media_storage.hurl`。
- **核心改动**：
  - **决策与契约文档**：新增 `docs/adr/0013-large-storage-and-write-rbac.md`，同步更新 `docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`。
  - **Aegis 原语演进（策略 / 授权 / 运行时 / 原生 IPC / 网关 / Builder）**：
    - `src/policy.rs` & `src/lib.rs`：新增 `MAX_STORAGE_OBJECT_BYTES = 65536`（省略 `max_object_bytes` 时仍默认 `min(max_bytes, 4096)` 保持 100% 向后兼容）；新增可选 `capabilities.storage.write_roles`（0–16 个合法角色名）与 `Manifest::storage_allows_write_subject`。
    - `src/grant.rs` & `src/runtime.rs`：`storage_get`/`storage_put` 及运行时线性内存边界改按 `policy.storage_max_object_bytes()` 校验；`storage_put`/`storage_delete` 在触达 `StorageBackend` 前强制校验 `write_roles`（拒绝时 0 后端写入/删除/配额变更）；维持原子租户配额预留、删除退款与 `TenantStorage` + 对象历史 `sources` 单调继承。
    - `src/worker.rs`：原生隔离 IPC 对 `STORAGE_PUT` 载荷与回复帧提升至 `MAX_STORAGE_OBJECT_BYTES`（64 KiB），`SECRET_MAC`/`NET_CALL` 仍维持 `MAX_IO_BYTES`（4 KiB）。
    - `src/http.rs`：`HttpGatewayServer` 新增 `with_storage(&dyn StorageBackend)` 并在 `serve_one()` 绑定至单请求 `Grant`。
    - `src/bin/aegis-builder.rs`：显式拒绝 >4 KiB `storage_max_object_bytes` 或声明 `storage.write_roles` 的清单打包至 Hermit（附双单测，同时保留 `examples/commerce.yaml` 兼容）。
  - **安全测试（允许 + 拒绝 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/large_storage.rs`（4 项测试）：覆盖清单校验与默认 4 KiB 兼容、管理员上传/公开读取/删除 8 KiB 对象 + 配额精确记账退款 + `SqliteStorageBackend` 跨重开持久化、超 `max_object_bytes`/超租户 `max_bytes` 原子拒绝与匿名/`member` 0 变更拒绝、以及**恶意 Wasm 在公开路由篡改/删除对象被 `write_roles` 硬阻断（0 变更）**和**高密污点跨 6 KiB 存储对象持久化后仍被 M1 门禁阻断出网（0 出网调用）**。
  - **Target 2 Ghost CMS Core `S2-04` 纯 Blood 实现**：
    - `evolution-loop/targets/02-ghost-cms-core/app/{manifest.yaml,aegis.blood,package.blood,lib.blood}`：声明媒体路由与 `storage`（`max_bytes: 262144`、`max_object_bytes: 32768`、`write_roles: [admin, editor]`），重新生成同步 SDK，并在纯 Blood 实现 `POST /ghost/api/admin/media/upload`、`GET /ghost/api/content/media/{key}`、`DELETE /ghost/api/admin/media/{key}`。
    - `examples/ghost_gateway.rs` & `evolution-loop/targets/02-ghost-cms-core/run-conformance.sh`：挂载持久化 `SqliteStorageBackend`，注入 6400 字节确定性载荷并接入 `03_media_storage.hurl`。
- **受影响的信任边界与不变量**：
  - 保持 `I01–I07` 与 `F01–F04` 零退化，ABI v1/v2/v3 签名完全向后兼容；Hermit Builder 显式拒绝大对象/角色扩展并保留 `commerce` 基线可用。
  - 新增宿主存储防线：即使恶意 Wasm 替换件在公开媒体读取路由中调用 `aegis_storage_put`/`delete`，也会在宿主侧被 `write_roles` 拦截，无法破坏租户对象或配额。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib && cargo fmt --manifest-path platform/hermit/Cargo.toml --check`：**ALL CHECKS PASSED**（含 `tests/large_storage.rs` 4/4、`aegis-builder` 4/4、`tests/declassification.rs` 5/5、`tests/rbac_projection.rs` 4/4、全量 Rust 测试、`orders`/`compute`/`commerce` 回归、Target 1 全量 13/13 Hurl / 157 请求、`ghost_cms` 2/2 Blood 单测及 Target 2 `01` (9) + `02` (5) + `03` (5) 全部通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（Hermit Builder 已对 >4 KiB 存储和 `write_roles` 显式拒绝）；`HttpGatewayServer` 尚未挂载 `NetworkBackend`（将在下一轮 `S2-05` 接入）。
- **下一轮（Iteration 13）最小任务**：攻克 Target 2 最后一片 **`S2-05`（Publish Webhooks via Network + M1 Flow gate）** — 在 `HttpGatewayServer` 增加 `.with_network(&dyn NetworkBackend)`，为 `ghost_gateway` 挂载受控 Webhook 观测端点（或测试桩），在 Ghost `manifest.yaml` 声明 `network.operations`（`publish_webhook`，`allow_sources: [public, { declassified: publish_post }]`）并在纯 Blood `handle_admin_update_post` 发布后调用 `Network.call("publish_webhook", proj)`，补齐端到端恶意 Wasm 污点外泄 0 出网验证，跑通全部 4/4 Ghost 冻结 Hurl 套件（`01..04`）并将 **Target 2 (`02-ghost-cms-core`) 推进至 `completed`**、切换 `active_target` 至 Target 3 (`03-erp-inventory-invoice`)！

## Iteration 13 — 完成 `S2-05` 与 **Target 2 (`02-ghost-cms-core`) 全量达标**：发布 Webhook M1 信息流闭环并切换至 Target 3 ERP（2026-12-28）

- **目标**：打通 Ghost Core 收官切片 `S2-05`（`04_publish_webhook.hurl`），将受控 `NetworkBackend` 接入 `HttpGatewayServer`，验证只有经 `Data.declassify("publish_post")` 降级且未混入高密污点的发布事件才能经 `Network.call("publish_webhook")` 外发，并在全量 4/4 冻结契约套件通过后正式完成 **Target 2（`TryGhost/Ghost`）**、切换至 **Target 3（`03-erp-inventory-invoice`）**。
- **核心改动**：
  - **HTTP 网关扩展**：`src/http.rs` 为 `HttpGatewayServer` 新增 `with_network(&dyn NetworkBackend)` 并在 `serve_one()` 挂载至单请求 `Grant`（零 ABI 破坏、零 Hermit 回归）。
  - **端到端网关安全测试（允许 + 拒绝 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/declassification.rs` 新增 `http_gateway_delivers_declassified_webhook_and_blocks_member_and_tainted_wasm`（全套件 6/6）：经真实 TCP `HttpGatewayServer::with_network` 验证——普通 `member` 请求在网关层被 `403` 拒收（0 Wasm 执行、0 Webhook）；`admin` 合法发布返回 `200` 且宿主 `MemoryNetworkBackend` 收到恰好 1 次脱敏 Webhook（无 `internal_notes`）；恶意 Wasm 读取 `draft_posts` 后再调用 `declassify` 试图外发被 M1 污点门禁硬阻断（HTTP `500` 且宿主实测 **0 次出网**）。
  - **Ghost Core `S2-05` 纯 Blood 实现与宿主观测校验**：
    - `evolution-loop/targets/02-ghost-cms-core/app/{manifest.yaml,aegis.blood,package.blood,util.blood,lib.blood}`：声明 `network.operations[publish_webhook]`（`allow_sources: [public, { declassified: publish_post }]`），重新生成同步 SDK；`util.blood` 新增 `json_get_bool` 及单测；`lib.blood` 的 `handle_admin_update_post` 在 `notify_webhook == true` 时调用 `Network.call("publish_webhook", proj)` 并在响应中返回 `"webhook_dispatched": true`。
    - `examples/ghost_gateway.rs`：新增 `LoggingWebhookBackend` 挂载至网关并输出 `WEBHOOK_DELIVERED` 宿主观测日志；`run-conformance.sh` 接入全部 4/4 Hurl 套件并在宿主侧断言恰好收到 1 次 `publish_webhook` 且载荷绝不含 `PRIVATE-WEBHOOK-SECRET`/`internal_notes`。
- **里程碑总结（Target 2 `02-ghost-cms-core` Completed）**：
  - 在 Iteration 9–13 中以 `TryGhost/Ghost`（锁定上游提交 `9d08eef4b21182f9b7fbfd75eb98a2151222dacc`）驱动沉淀了 **ADR 0011 / 0012 / 0013**：宿主强制 HTTP/Data RBAC 与字段级白名单读投影（含反侧信道过滤校验）、宿主受控信息流降级（`aegis_data_declassify` + `FlowSource::Declassified` 单调污点防洗白）、64 KiB 大对象存储与 `storage.write_roles` 写/删角色门禁，以及 `HttpGatewayServer` 完整 Data/Storage/Network/Secrets/Clock 挂载。全量保持 `I01–I07`、`F01–F04`、ABI v1/v2/v3 向后兼容及 Hermit 显式拒绝。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib && cargo fmt --manifest-path platform/hermit/Cargo.toml --check`：**ALL CHECKS PASSED**
    - 安全测试：`tests/declassification.rs` 6/6、`tests/large_storage.rs` 4/4、`tests/rbac_projection.rs` 4/4、`aegis-builder` 4/4 及全量 `cargo test --locked`、`orders`/`compute`/`commerce` 全部通过。
    - Target 1（RealWorld Conduit）：**13/13** 上游未修改 Hurl 套件（157 请求）全绿。
    - Target 2（Ghost CMS Core）：Blood 单测 2/2 通过，**4/4** 冻结 Hurl 套件（21 请求：`01` 9 + `02` 5 + `03` 5 + `04` 2）+ 宿主 Webhook 0 隐私泄漏断言全绿。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（Hermit Builder 已对全部未实现扩展显式拒绝，且保留 `orders`/`compute`/`commerce` Hermit 构建基线）。
- **下一轮（Iteration 14）最小任务**：正式启动 **Target 3（`03-erp-inventory-invoice` — `inventree/InvenTree` + `crater-invoice-inc/crater`）** 的 **`S3-01`** — 通过 `gh api` 拉取 `inventree/InvenTree`（库存/零件/库位/采购与销售单）与 `crater-invoice-inc/crater`（发票/税率/分期付款）真实上游 API 规范快照至 `evolution-loop/targets/03-erp-inventory-invoice/upstream/`，梳理并冻结 ERP 黑盒 Hurl 契约套件（覆盖库存加减转移、并发不超卖、审批流 RBAC、发票全生命周期与财务防篡改审计、文档导出与支付 Webhook），并细化 **`GAP-008`（跨多记录/多集合原子事务 Data 原语）** 的精确契约。

## Iteration 14 — 完成 `S3-01`：拉取 `InvenTree` + `Crater` 上游 ERP 规范快照、冻结 4 套 43 步黑盒契约并细化 `GAP-008`（2026-12-28）

- **目标**：锁定 Target 3（`inventree/InvenTree` + `crater-invoice-inc/crater`）真实上游 API 规范与状态码快照，冻结覆盖库存流水/审批订单/发票付款审计/文档导出与税务 Webhook 的 4 套黑盒 Hurl 契约套件，并精确定义驱动 Aegis 原语演进的最后一个核心缺口 `GAP-008`。
- **核心改动**：
  - **上游规范快照**：通过 `gh api` 拉取 7 份核心上游文件至 `evolution-loop/targets/03-erp-inventory-invoice/upstream/`，锁定双仓库提交于 `UPSTREAM_SHAS`：
    - `inventree/InvenTree`（`8e5005a7b0c3df83242c952f41f506e91ba2c0e5`）：`stock/status_codes.py`、`stock/api.py`、`order/status_codes.py`、`order/api.py`。
    - `crater-invoice-inc/crater`（`05d5ce26fdd8d9466009163444e944259bc0cc2a`）：`routes/api.php`、`models/Invoice.php`、`models/Payment.php`。
  - **冻结黑盒契约套件与映射文档**：
    - `evolution-loop/targets/03-erp-inventory-invoice/README.md`
    - `evolution-loop/targets/03-erp-inventory-invoice/conformance/01_inventory_stock_ledger.hurl`（`S3-02`/`S3-03`，11 步：零件/库位/库存加减/超卖 409/原子跨库转移/盘点/不可篡改 `stock_ledger`）
    - `evolution-loop/targets/03-erp-inventory-invoice/conformance/02_orders_approval_rbac.hurl`（`S3-04`，14 步：SO/PO 审批 RBAC `403`/未批拒发 `409`/审批后原子扣减与入库）
    - `evolution-loop/targets/03-erp-inventory-invoice/conformance/03_invoicing_payments_audit.hurl`（`S3-05`，12 步：Crater 整数分发票与税额/草稿拒付 `409`/超付 `422`/分期结清/已付拒作废 `409`/未付作废/只追加 `financial_audit`）
    - `evolution-loop/targets/03-erp-inventory-invoice/conformance/04_invoice_export_and_tax_webhook.hurl`（`S3-06`，6 步：>4 KiB 发票文档 Storage 导出与 `write_roles` 门禁 + 宿主降级剥离 `internal_bank_ref` 外发 `tax_webhook`）
  - **原语缺口细化**：更新 `evolution-loop/gap-log.md` 中 `GAP-008` 为声明式有界批次原子事务原语 `aegis_data_tx(ops_ptr, ops_len) -> i32`（`capabilities.data.transactions: true`、`max_tx_ops: 1..=16`、单次 `BEGIN IMMEDIATE` / 内存快照提交、任一步 CAS/唯一/所有权/角色失败即整体回滚、绝不跨 Wasm 持锁或开放任意 SQL）。
- **受影响的信任边界与不变量**：本轮未修改可信底座 Rust 源码，保持 `I01–I07`、`F01–F04`、Target 1（13/13）及 Target 2（4/4）零退化。
- **验证命令与结果**：
  - 4 份 ERP `.hurl` 契约经 `hurl_runner.parse_hurl` 全部解析通过（11 + 14 + 12 + 6 = 43 步）。
  - `./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**（全量 Rust 测试、`clippy -D warnings`、`cargo fmt`、Hermit fmt、`orders`/`compute`/`commerce`、Target 1 13/13 Hurl、Target 2 4/4 Hurl 全部通过）。
- **未运行项与限制**：Target 3 业务与 `GAP-008` 原语尚未实现（下一轮起攻克 `GAP-008` / `S3-02`）。
- **下一轮（Iteration 15）最小任务**：攻克 **`GAP-008` + `S3-02`（ADR 0014：声明式有界多记录原子事务原语 `aegis_data_tx`）** — 在 `src/policy.rs`、`src/data.rs`（`MemoryDataBackend` 与 `SqliteDataBackend` 单事务原子执行/全量回滚）、`src/grant.rs`、`src/abi.rs`、`src/runtime.rs`、`src/lib.rs`、`src/bin/aegis-sdk.rs`、`src/bin/aegis-builder.rs`（Hermit 显式拒绝）及 `docs/` 完整落地 `aegis_data_tx`，并在 `tests/data_transactions.rs` 补齐允许路径（跨集合原子写入）、拒绝路径（CAS 冲突/唯一冲突/超批大小整批回滚 0 残留）、并发多线程库存扣减不超卖验证，以及**恶意 Wasm 替换路径**（试图在事务内篡改只追加 `stock_ledger`/`financial_audit` 或跨角色写受限集合 → 整批拒绝 0 写入）。

## Iteration 15 — 攻克 `GAP-008` + 完成 `S3-02`：声明式有界多记录原子事务原语 `aegis_data_tx`（ADR 0014）（2026-12-28）

- **目标**：攻克原语缺口清单中最后一项开放缺口 `GAP-008` 并完成 Target 3 切片 `S3-02`，在零任意 SQL、零跨 Wasm 持锁的前提下落地多记录/多集合原子事务批次原语 `aegis_data_tx`，同时在内存与 SQLite 双后端验证并发不超卖、原子回滚与防恶意 Wasm 篡改只追加账本。
- **核心改动**：
  - **决策与契约文档**：新增 `docs/adr/0014-declarative-atomic-data-transactions.md`，同步更新 `docs/adr/README.md`、`docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md`。
  - **Aegis 原语演进（策略 / 后端 / 授权 / ABI / 运行时 / SDK / Builder）**：
    - `src/policy.rs` & `src/lib.rs`：新增 `MAX_DATA_TX_OPS = 32`、`capabilities.data.transactions`（默认 `false`）与 `max_tx_ops`（1–32，默认 16），新增 `Manifest::{uses_data_tx, data_max_tx_ops}` 并导出 `DataTxOutcome` / `MAX_DATA_TX_OPS`。
    - `src/data.rs`：新增 `DataTxOutcome`、`RawDataTxOp`（`#[serde(deny_unknown_fields)]` 支持 `insert` / `update(expected_version, if_match)` / `delete`）、`ValidatedTxOp` 与 `DataBackend::execute_tx`；`MemoryDataBackend` 基于单锁克隆快照实现 100% 原子提交/回滚，`SqliteDataBackend` 基于单次 `TransactionBehavior::Immediate` 全参数化 SQL 事务实现原子提交/自动回滚（并同步将单记录写升级为 `Immediate`）。
    - `src/grant.rs`：新增 `Grant::data_tx(ops_json)` — 进入后端前对全批每一项执行集合存在性、`DataOp` 权限（保护只追加账本）、`allowed_roles`、record ID、JSON 对象大小与 `if_match` ⊆ `readable_fields` 反侧信道校验（拒绝时 0 后端访问），扣减预算并单调附加 M1 `FlowSource::TenantData { resource: "data:tx" }`。
    - `src/abi.rs`、`src/runtime.rs`、`src/bin/aegis-sdk.rs`、`src/bin/aegis-builder.rs`：新增可选导入 `env.aegis_data_tx((i32,i32)->i32)` 与 SDK 生成 `Data.tx(ops: [u8]) -> i32`；Hermit Builder 补齐显式拒绝 `data.transactions: true` 的单测。
  - **安全与并发测试（允许 + 拒绝 + 并发防超卖 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/data_transactions.rs`（4 项测试）：覆盖清单边界与未授权/错签名导入拒绝、内存+SQLite 双后端跨集合原子转移与失败全量回滚（0 残留）、**10 线程并发扣减 50 件库存（每次 20 件）在内存与 SQLite 双后端均精确提交 2 次、剩余 10 件、0 超卖、账本精确 2 条**，以及恶意 Wasm 在事务内删除/修改只追加 `stock_ledger`、跨角色写 `invoices`、`if_match` 探测隐藏字段（全部 0 后端命中）和 `data_tx` 后试图经 `public_ping` 外发（M1 阻断 0 出网）。
- **受影响的信任边界与不变量**：
  - 全量保持 `I01–I07` 与 `F01–F04`，至此 **`GAP-001` 至 `GAP-009` 全部 9 项原语缺口均已解决**；ABI v1/v2/v3 向后兼容，Hermit Builder 继续显式拒绝 `capabilities.data`。
- **验证命令与结果**：
  - `aegis-sdk generate` 实测生成 `fn tx(ops: [u8]) -> i32 = "aegis_data_tx";` 与 `"aegis_data_tx"` 符号。
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib && cargo fmt --manifest-path platform/hermit/Cargo.toml --check`：**ALL CHECKS PASSED**（含 `tests/data_transactions.rs` 4/4、`aegis-builder` 4/4、`tests/declassification.rs` 6/6、`tests/large_storage.rs` 4/4、`tests/rbac_projection.rs` 4/4、全量 Rust 测试、`orders`/`compute`/`commerce`、Target 1 13/13 Hurl、Target 2 4/4 Hurl 全部通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（Hermit Builder 已对 `capabilities.data` 显式拒绝）。
- **下一轮（Iteration 16）最小任务**：攻克 Target 3 **`S3-03`（InvenTree 库存零件、库位、原子加减/转移/盘点与不可篡改流水账本）** — 创建 `evolution-loop/targets/03-erp-inventory-invoice/app/`（`manifest.yaml` 声明 ERP 全套角色、只追加 `stock_ledger`/`financial_audit` 与 `transactions: true`，由 `aegis-sdk generate` 生成 `aegis.blood`/`package.blood`）及 `examples/erp_gateway.rs` + `run-conformance.sh`，用纯 Blood 实现 `S3-03` 全部库存路由并通过 `01_inventory_stock_ledger.hurl`（11 步）！

## Iteration 16 — 完成 `S3-03`：纯 Blood InvenTree 库存零件/库位/原子加减转移盘点与只追加流水账本（2026-12-28）

- **目标**：在纯 Blood 中构建 Target 3 ERP 应用 `erp_core` 并打通 `S3-03`（`01_inventory_stock_ledger.hurl`，11 步），利用上一轮落地的 `Data.tx` 原子事务与 `if_match` 乐观锁实现库存加减、防超卖、跨库位原子转移、盘点及只追加不可篡改 `stock_ledger` 审计。
- **核心改动**：
  - **纯 Blood ERP 核心应用（`evolution-loop/targets/03-erp-inventory-invoice/app/`）**：
    - `manifest.yaml`：按最小权限原则声明 `S3-03` 11 条受保护路由（`required_roles: [clerk, approver, admin]`）、`transactions: true`（`max_tx_ops: 8`）与 4 个集合（`parts`/`locations`/`stock_items` 与只追加 `stock_ledger: [get, insert, query]`，不开放任何 `delete`）。
    - `aegis.blood` & `package.blood`：由 `aegis-sdk generate` 生成同步（含 `Data.tx` 且不含 `Data.delete`）。
    - `util.blood`、`inventory.blood`、`lib.blood`：实现零件/库位创建查询、库存创建与 `add`/`remove`/`transfer`/`count`（每次库存变动均与 `stock_ledger` 写入打包为单次 `Data.tx` + `if_match: {"quantity": cur_qty}` 原子提交，超卖返回 `409` 且 0 写入，转移操作 3-op 原子提交源库扣减 + 目标库入库 + `STOCK_MOVE=20` 流水）及 `GET /api/stock/track`（含 2 项 Blood 单测）。
  - **ERP 本地网关与契约回归接入**：
    - `examples/erp_gateway.rs`：签发 `clerk`/`approver`/`accountant`/`admin` 四角色本地测试令牌，挂载持久化 `SqliteDataBackend`、`SqliteStorageBackend` 与 `LoggingErpWebhookBackend`。
    - `evolution-loop/targets/03-erp-inventory-invoice/run-conformance.sh`（自动被 `loop-check.sh` 发现执行）：构建 `target/erp_core.wasm` 并跑通 `01_inventory_stock_ledger.hurl`（11 请求）。
- **受影响的信任边界与不变量**：本轮未改动可信底座 Rust 源码（全部业务留在 Blood），零退化保持 `I01–I07` 与 `F01–F04`，只追加 `stock_ledger` 在清单与运行时层均无 `update`/`delete` 权限。
- **验证命令与结果**：
  - `cargo fmt && ./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**
    - 全量 Rust 测试（含 `data_transactions` 4/4、`declassification` 6/6、`large_storage` 4/4、`rbac_projection` 4/4、`aegis-builder` 4/4）、`clippy -D warnings`、Hermit fmt、`orders`/`compute`/`commerce` 全部通过。
    - Target 1（13/13 Hurl / 157 请求）、Target 2（4/4 Hurl / 21 请求）、Target 3（`erp_core` 2/2 Blood 单测 + `01_inventory_stock_ledger.hurl` 11/11 请求）全绿。
- **未运行项与限制**：Target 3 剩余 3 个业务切片（`S3-04` 审批订单、`S3-05` 发票付款审计、`S3-06` 文档导出与税务 Webhook）将在后续 3 轮逐一完成。
- **下一轮（Iteration 17）最小任务**：攻克 Target 3 **`S3-04`（InvenTree 采购单 PO 与销售单 SO 审批 RBAC + 发货/收货原子联动库存）** — 在 `erp_core` 清单增量声明 `sales_orders` / `purchase_orders` 集合及 `/api/order/{so,po}` 路由（审批端点 `/approve`、`/issue` 宿主强制 `required_roles: [approver, admin]`），同步 SDK，新增纯 Blood `orders.blood` 用 `Data.tx` 实现审批后发货原子扣减库存与收货原子入库，接入并跑通 `02_orders_approval_rbac.hurl`（14 步）！






## Iteration 17 — 完成 `S3-04`：纯 Blood InvenTree 采购/销售单 RBAC 审批流与原子库存联动（2026-12-28）

- **目标**：在不扩大可信原语边界的前提下，复用 `GAP-002`（`Identity.subject`）、`GAP-009`（宿主 HTTP/Data RBAC）与 `GAP-008`（`Data.tx` + `if_match`）完成 Target 3 切片 `S3-04`（`02_orders_approval_rbac.hurl`，14 步），并补充针对 `erp_core` 真实清单的允许/拒绝/恶意 Wasm 替换宿主侧安全测试。
- **核心改动**：
  - **清单与 SDK 校验**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml`：增量声明 6 条订单路由（`/api/order/so/{id}/approve` 与 `/api/order/po/{id}/issue` 宿主强制 `required_roles: [approver, admin]`）及 3 个集合：`sales_orders`、`purchase_orders` 与只追加且仅限审批角色的 `order_approvals`（`operations: [get, insert, query]`，`allowed_roles: [approver, admin]`）；经 `aegis-sdk generate` 比对确认生成绑定 `aegis.blood` / `package.blood` 零差异。
  - **纯 Blood 订单审批与原子库存联动**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/orders.blood`：实现 `handle_create_so` / `handle_approve_so` / `handle_ship_so` 与 `handle_create_po` / `handle_issue_po` / `handle_receive_po` 及 Blood 单测；审批时通过 2-op `Data.tx` 原子更新订单状态（`if_match: {"status": 10}`）并写入不可篡改 `order_approvals`（记录宿主 `Identity.subject()`）；未审批发货返回 `409`；发货/收货通过 3-op `Data.tx` 原子联动订单状态、库存数量（`if_match: {"quantity": cur_qty}`）与 `stock_ledger`（`code=41`/`40`）。
    - `evolution-loop/targets/03-erp-inventory-invoice/app/inventory.blood` & `lib.blood`：导出 `build_stock_doc`/`build_ledger_doc` 复用并接入 6 条 PO/SO 路由。
  - **宿主侧安全测试（允许 + 拒绝 + 恶意 Wasm 替换）**：
    - `tests/data_transactions.rs` 新增 `erp_order_approval_rbac_allow_deny_and_malicious_wasm_replacement`（全套件 5/5）：直接加载 `erp_core/manifest.yaml`，在宿主观测验证——`clerk` 访问 `/approve`/`/issue` 在启动 Wasm 前被拒绝且 0 后端访问；`approver` 合法审批原子写入 `sales_orders` 与 `order_approvals`；恶意 `clerk` Wasm 在允许路由 `/api/order/so` 试图通过 `Data.tx` 伪造 `order_approvals` 被宿主 Data RBAC 整批拒收（0 写入）；恶意 `approver` Wasm 试图篡改只追加 `order_approvals` 被拒收（0 写入、原记录未变）。
  - **契约回归接入**：
    - `evolution-loop/targets/03-erp-inventory-invoice/run-conformance.sh`：接入 `02_orders_approval_rbac.hurl`（与 `01_inventory_stock_ledger.hurl` 串联）。
- **受影响的信任边界与不变量**：本轮未修改可信底座 `src/`，全量保持 `I01–I07` 与 `F01–F04`；订单审批权与审批记录防伪/防篡改均由宿主 HTTP `required_roles` 与只追加 `order_approvals.allowed_roles` 双重硬保障。
- **验证命令与结果**：
  - `cargo fmt && cargo test --locked --test data_transactions`：5/5 通过。
  - `./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**（`cargo fmt --check`、`clippy -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归、Target 1 13/13 Hurl / 157 请求、Target 2 4/4 Hurl / 21 请求、Target 3 `erp_core` 3/3 Blood 单测 + `01_inventory_stock_ledger.hurl` 11/11 + `02_orders_approval_rbac.hurl` 14/14 全部通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（本轮未触碰可信内核与 Builder 逻辑）；Target 3 剩余 2 个业务切片（`S3-05`、`S3-06`）。
- **下一轮（Iteration 18）最小任务**：攻克 Target 3 **`S3-05`（Crater 整数分发票、税率、分期付款、作废与只追加财务审计）** — 在 `erp_core` 清单增量声明 `invoices`、`payments`（只追加）与 `financial_audit`（只追加）集合（均限定 `allowed_roles: [accountant, admin]`）及 `/api/v1/invoices`、`/send`、`/void`、`/api/v1/payments`、`/api/v1/audit` 路由（`required_roles: [accountant, admin]`），新增纯 Blood `invoicing.blood` 实现整数分税额计算（`tax_cents = subtotal_cents * tax_rate_bps / 10000`）与 `Data.tx` 原子付款/作废 + 审计入账，补充宿主侧角色隔离/审计防篡改测试，接入并跑通 `03_invoicing_payments_audit.hurl`（12 步）！

## Iteration 18 — 完成 `S3-05`：纯 Blood Crater 整数分发票、税率、分期付款、作废与只追加财务审计（2026-12-28）

- **目标**：在不改动可信底座 `src/`、不扩大原语边界的前提下，复用宿主 HTTP/Data RBAC（`GAP-009`）、不可伪造主体身份（`GAP-002`）与声明式原子事务 `Data.tx`（`GAP-008`）完成 Target 3 切片 `S3-05`（`03_invoicing_payments_audit.hurl`，12 步），实现与 Crater 语义一致的整数分财务状态机与防篡改审计（`I06`）。
- **核心改动**：
  - **清单与 SDK 校验**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml`：增量声明 5 条财务路由（`POST /api/v1/invoices`、`/send`、`/void`、`POST /api/v1/payments`、`GET /api/v1/audit`，全部宿主强制 `required_roles: [accountant, admin]`）及 3 个集合：`invoices`（`unique_fields: [invoice_number]`）、只追加 `payments` 与只追加 `financial_audit`（全部限定 `allowed_roles: [accountant, admin]`，无 `delete` 且 `payments`/`financial_audit` 无 `update`）；经 `aegis-sdk generate` 比对确认生成绑定 `aegis.blood` / `package.blood` 零差异。
  - **纯 Blood 财务逻辑**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/invoicing.blood`：实现整数分税额计算 `compute_tax_cents`（`(subtotal_cents * tax_rate_bps) / 10000`）、发票全生命周期（`DRAFT` -> `SENT` -> `PARTIALLY_PAID` / `PAID`+`COMPLETED` 或未付 `VOID`）、草稿拒付 `409`、超付拒收 `422`、已付拒作废 `409` 及 Blood 单测；所有状态迁移与付款均通过 `Data.tx` + `if_match` 原子更新发票并同步写入不可篡改 `payments` / `financial_audit`（含宿主 `Identity.subject()` 与 `Clock.now_ms()`）。
    - `evolution-loop/targets/03-erp-inventory-invoice/app/lib.blood`：接入 5 条 Crater 财务路由。
  - **宿主侧安全测试（允许 + 拒绝 + 恶意 Wasm 替换）**：
    - `tests/data_transactions.rs` 新增 `erp_financial_rbac_and_audit_immutability_allow_deny_and_malicious_wasm`（全套件 6/6）：加载 `erp_core` 真实清单验证——`clerk`/`approver` 访问财务路由在启动 Wasm 前被拒绝且 0 后端访问；`accountant` 合法执行 3-op 原子分期付款（`invoices`+`payments`+`financial_audit`）；恶意 `clerk` Wasm 在允许路由 `/api/order/so` 伪造 `invoices` 被宿主 Data RBAC 拒绝（0 写入）；恶意 `accountant` Wasm 试图修改或删除只追加 `financial_audit`/`payments` 被整批拒绝（0 写入，原记录完好）。
  - **契约回归接入**：
    - `evolution-loop/targets/03-erp-inventory-invoice/run-conformance.sh`：接入 `03_invoicing_payments_audit.hurl`（与 `01`、`02` 串联）。
- **受影响的信任边界与不变量**：本轮未改动可信底座 `src/`，全量保持 `I01–I07` 与 `F01–F04`；财务职责分离与账本不可篡改均由宿主 HTTP `required_roles` + Data `allowed_roles` + 只追加操作白名单三重硬保障。
- **验证命令与结果**：
  - `cargo fmt && cargo test --locked --test data_transactions`：6/6 通过。
  - `./evolution-loop/scripts/loop-check.sh`：**ALL CHECKS PASSED**（`cargo fmt --check`、`clippy -D warnings`、全量 `cargo test --locked`、Hermit fmt、`orders`/`compute`/`commerce` 回归、Target 1 13/13 Hurl / 157 请求、Target 2 4/4 Hurl / 21 请求 + 宿主 Webhook 校验、Target 3 `erp_core` 4/4 Blood 单测 + `01` 11/11 + `02` 14/14 + `03` 12/12 全部通过）。
- **未运行项与限制**：未在 QEMU 重跑 Hermit 镜像矩阵（本轮未触碰可信内核与 Builder）；Target 3 仅剩最后 1 个切片 `S3-06`。
- **下一轮（Iteration 19 — 最终收官切片 `S3-06`）最小任务**：攻克 Target 3 收官切片 **`S3-06`（>4 KiB 发票文档导出 Storage + 宿主受控降级税务 Webhook M1 Flow）** — 在 `erp_core/manifest.yaml` 增量声明只读目标集合 `tax_reports`、`declassifications: [tax_report]`（剥离 `internal_bank_ref`）、`storage`（`max_bytes: 262144`、`max_object_bytes: 32768`、`write_roles: [accountant, admin]`）、`network.operations[tax_webhook]`（`allow_sources: [public, { declassified: tax_report }]`）与 3 条路由（`/export`、`/document`、`/notify-tax`），重新生成同步 SDK，在纯 Blood `invoicing.blood` 实现文档导出/读取/降级外发，补充跨能力 ERP 端到端恶意 Wasm 替换防泄密安全测试，接入 `04_invoice_export_and_tax_webhook.hurl`（6 步）+ 宿主 Webhook 零隐私字段校验，跑通全量 `loop-check.sh` 后将 Target 3 与顶层状态设为 `completed`、提交本地分支并删除自动循环触发器！

## Iteration 19 — 完成 `S3-06` 与 **全部 3 大开源靶标 100% 收官（Loop Completed）**（2026-12-28）

- **目标**：攻克 Target 3 最后一个切片 `S3-06`（`04_invoice_export_and_tax_webhook.hurl`，6 步），将大对象 `Storage`（>4 KiB + `write_roles`）与受控降级 `Data.declassify` + `Network` M1 信息流门禁在 ERP 场景端到端贯通，并完成全量开源驱动原语迭代循环收官与定时触发器自动停机。
- **核心改动**：
  - **清单与生成 SDK**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/manifest.yaml`：增量声明 3 条路由（`POST /api/v1/invoices/{id}/export`、`GET /api/v1/invoices/{id}/document`、`POST /api/v1/invoices/{id}/notify-tax`，全部宿主强制 `required_roles: [accountant, admin]`）、只读目标集合 `tax_reports`、宿主受控降级规则 `declassifications: [tax_report]`（从 `invoices` 投影至 `tax_reports`，宿主强剥离 `internal_bank_ref`）、大对象 `storage`（`operations: [read, write]`、`max_bytes: 262144`、`max_object_bytes: 32768`、`write_roles: [accountant, admin]`，最小权限不开放 `delete`）及 `network.operations[tax_webhook]`（`allow_sources: [public, { declassified: tax_report }]`），将 `compute.fuel` 提升至 `20000000`。
    - `evolution-loop/targets/03-erp-inventory-invoice/app/{aegis.blood,package.blood}`：经 `aegis-sdk generate` 重新生成同步（暴露 `Data.declassify`、`Storage.{get,put}`、`Network.call`，保持零 `Data.delete`/`Storage.delete`）。
  - **纯 Blood 业务逻辑**：
    - `evolution-loop/targets/03-erp-inventory-invoice/app/invoicing.blood` & `lib.blood`：实现 `handle_export_invoice`（先调 `Data.declassify("tax_report", id)` 在宿主剥离 `internal_bank_ref`，拼入 >5 KiB `notes_blob` 写入租户 `Storage`）、`handle_get_invoice_document`（从 `Storage` 完整取回并回传准确字节数）与 `handle_notify_tax`（仅调 `Data.declassify("tax_report", id)` + `Network.call("tax_webhook", proj)`，保持干净 `Declassified` 污点供 M1 门禁校验），并扩展 Blood 单测覆盖全部新路由参数提取与文档键生成。
  - **跨能力安全测试（允许 + 拒绝 + 恶意 Wasm 替换，宿主侧观测）**：
    - `tests/data_transactions.rs` 新增 `erp_cross_capability_export_and_declassified_tax_webhook_security`（全套件 7/7）：直接加载 `erp_core` 真实清单验证——`clerk` 访问 `/export`/`/notify-tax` 在启动 Wasm 前被拒且 0 Webhook 出网；`accountant` 合法降级外发精确产生 1 次脱敏 `tax_webhook`（宿主实测含 `INV-EXP-1` 且零 `PRIVATE-BANK-ROUTING`/`internal_bank_ref`）；恶意 `accountant` Wasm 读取原始 `invoices` 再调 `declassify` 试图洗白污点外发被 M1 硬阻断（0 额外出网）；恶意 `clerk` Wasm 在允许路由 `/api/order/so` 试图覆盖导出文档被 `storage.write_roles` 硬阻断（原 6000 字节文档完好）。
  - **完整 ERP 契约回归与宿主脱敏校验**：
    - `evolution-loop/targets/03-erp-inventory-invoice/run-conformance.sh`：注入 >5 KiB `invoice_doc_padding`，串联全部 4/4 ERP 冻结 Hurl 套件（43 请求），并在宿主网关日志断言恰好收到 1 次 `WEBHOOK_DELIVERED tax_webhook` 且绝不含 `PRIVATE-BANK-ROUTING`/`internal_bank_ref`。
- **全周期总收官成果（Iterations 0–19，共 7 份 ADR / 9 项原语缺口全清零 / 3 大开源靶标 18/18 切片全绿）**：
  - **沉淀的可信原语体系（ADR 0008–0014，解决 `GAP-001`–`GAP-009`）**：
    1. **ADR 0008**（`GAP-001`）：ABI v3 结构化 HTTP 请求/响应入口与网关前门禁；
    2. **ADR 0009**（`GAP-002`/`003`/`005`）：不可伪造 `SubjectContext` & RBAC、受控密码 KDF/签发 `Secret` 原语与粗粒度 `Clock`；
    3. **ADR 0010**（`GAP-004`）：声明式通用受控 `Data` 原语（零任意 SQL、租户/主体隔离、唯一约束、白名单过滤分页、CAS 乐观锁，内存+SQLite 双后端）；
    4. **ADR 0011**（`GAP-009`）：宿主强制 HTTP `required_roles`、Data `allowed_roles` 与字段级白名单读投影 `readable_fields`（含反侧信道约束）；
    5. **ADR 0012**（`GAP-006`）：宿主受控信息流降级 `aegis_data_declassify` 与 `FlowSource::Declassified`（单调污点防洗白）；
    6. **ADR 0013**（`GAP-007`）：64 KiB 大对象受控 `Storage`、原子租户配额与 `storage.write_roles` 写/删 RBAC；
    7. **ADR 0014**（`GAP-008`）：声明式有界多记录原子事务原语 `aegis_data_tx`（`expected_version` + 反侧信道 `if_match`，并发防超卖与只追加账本保护）。
  - **三大开源靶标 100% 行为一致性验证**：
    - **Target 1 (`01-realworld-cms` — `realworld-apps/realworld`)**：7/7 切片通过，**13/13** 官方未修改 Hurl 套件（157 请求）全绿；
    - **Target 2 (`02-ghost-cms-core` — `TryGhost/Ghost`)**：5/5 切片通过，**4/4** 冻结 Hurl 套件（21 请求）+ 宿主 Webhook 零泄密断言全绿；
    - **Target 3 (`03-erp-inventory-invoice` — `inventree/InvenTree` + `crater-invoice-inc/crater`)**：6/6 切片通过，**4/4** 冻结 Hurl 套件（43 请求）+ 宿主税务 Webhook 零泄密断言全绿。
  - **基线零退化**：全量 `I01–I07` 与 `F01–F04` 安全不变量保持，`orders`/`compute`/`commerce` 示例与 Hermit 显式拒绝基线零退化。
- **验证命令与结果**：
  - `cargo fmt && cargo test --locked --test data_transactions`：**7/7 通过**。
  - `./evolution-loop/scripts/loop-check.sh && cargo check --locked --no-default-features --lib && cargo fmt --manifest-path platform/hermit/Cargo.toml --check`：**ALL CHECKS PASSED**。
- **自动停机**：已按 `LOOP_PROTOCOL.md` 将 `evolution-loop/state.json` 置为 `completed`、本地提交并删除定时循环触发器 `blood-safe-oss-primitive-loop`。
