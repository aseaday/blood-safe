# Aegis (`blood-safe`) 开源软件驱动原语自发迭代协议

本协议用于驱动定时自动循环（及 `/goal` 长程执行）：通过将 GitHub 真实开源 **CMS** 与 **ERP** 项目的核心行为契约用 `blood-safe`（Blood 业务代码 + Aegis 可信原语）完整复刻至行为一致，以真实业务需求倒逼 Aegis 原语持续演进。

## 一、每轮循环的固定执行步骤（单轮只推进 1 个最小闭环）

每次被触发器或用户唤醒后，严格按以下顺序执行：

1. **恢复上下文（只读，不猜测）**
   - 检查 `git status --short --branch`，确认处于 `iter/oss-driven-primitives` 分支且工作区干净（若有未完成草稿，先评估续做或整理）。
   - 读取 `evolution-loop/state.json`、`evolution-loop/gap-log.md`、`evolution-loop/progress.md` 与根 `AGENTS.md`。
   - 若 `state.json` 中 `status == "completed"`，检查 `list_triggers` 并删除本循环触发器，直接汇报完成并结束。
   - 若 `state.json` 中 `status == "blocked"`，不强行推进，输出阻塞原因并确保触发器处于暂停状态。

2. **锁定本轮单一目标**
   - 从 `active_target` 中取第一个状态为 `in_progress` 或 `pending` 的切片（Slice）。
   - 若当前轮次发现已有切片被某个 `open` 状态的原语缺口（`GAP-xxx`）阻塞，则本轮先攻克**最小且可独立验证的 1 个原语缺口**；否则推进该切片的 Blood 业务实现与黑盒契约测试。

3. **架构过滤网（绝不把业务逻辑塞进可信底座 T）**
   - 撞墙时先判定缺口归属：
     - **纯业务 / 纯计算层**（路由分发、JSON 序列化/解析、slug 生成、状态机转换、价格税率计算、参数格式验证）→ **留在 Blood 业务侧解决**（必要时沉淀可复用 Blood 模块）。
     - **信任边界 / 系统能力层**（结构化请求/响应 ABI、通用受控 Data CRUD 与事务、主体/角色/所有权授权、受控时钟与单调 ID、大对象 Storage、受控信息流降级、受控密码/Token 签发、审批委托、审计与预算）→ **登记到 `gap-log.md` 并按原语工程标准改造 Aegis**。

4. **原语改造铁律（不可违反）**
   - 绝不放开 WASI、任意 SQL、原始密钥读取、任意 Socket/URL、或允许 Wasm 自报租户/主体身份。
   - 保持既有安全不变量 `I01–I07` 与 `F01–F04` 零退化。
   - 任何新增或扩展宿主操作必须同步检查/更新：
     - 策略解析 `src/policy.rs`
     - 授权与预算 `src/grant.rs`（及相关原语模块）
     - 静态契约 `src/abi.rs`
     - 运行时链接与执行 `src/runtime.rs`
     - SDK 生成器 `src/bin/aegis-sdk.rs` 与 Builder `src/bin/aegis-builder.rs`
     - 原生 IPC `src/worker.rs` / `src/main.rs` 与 Hermit 适配 `platform/hermit/`（未实现能力在构建/加载期显式拒绝，绝不静默降级）
     - 同步更新 `docs/05-manifest-spec.md`、`docs/08-wasm-runtime.md` 等契约文档；改变信任边界或协议兼容性时新增 `docs/adr/` 决策记录。
   - 权限/原语变更必须附带至少三类测试并在宿主侧观测真实访问：**允许路径、拒绝路径、不可信/恶意 Wasm 替换路径**。

5. **强制门禁验证**
   - 执行 `./evolution-loop/scripts/loop-check.sh`。
   - 若改了 `examples/` 模板或 `aegis-sdk`，同步验证原有 `orders` / `compute` / `commerce` 不回退。
   - 只有在契约测试（如 Target 1 对应的官方 `.hurl` 用例或等价黑盒断言）**真实通过**后，才能把对应切片标为 `passed`。

6. **状态持久化与本地提交**
   - 更新 `evolution-loop/state.json`（递增 `iteration`、更新切片状态、记录 `consecutive_failures`）。
   - 更新 `evolution-loop/gap-log.md`（标明已解决/新发现的原语缺口）和 `evolution-loop/progress.md`（追加本轮简报：目标、改了什么、安全测试、验证结果、下轮起点）。
   - 在本地分支 `iter/oss-driven-primitives` 执行 `git add` 与 `git commit`（**禁止自动 `git push`**）。

## 二、切换、完成与熔断规则

- **跨靶标切换**：当当前 `active_target` 的所有切片均为 `passed` 且完整契约套件 100% 通过，将该 target 标为 `completed`，自动将 `active_target` 切换至下一个 `pending` target（并在下一轮先拉取其上游规范与黑盒契约测试）。
- **全部完成自动停机**：当所有 targets 均为 `completed` 时，将顶层 `status` 设为 `completed`，调用 `list_triggers` 定位本循环触发器并调用 `delete_trigger` 停止后续定时唤醒，输出最终总结。
- **连续失败熔断**：同一切片连续 3 轮未能推进且遇到无法在当前环境解决的外部阻塞时，将顶层 `status` 设为 `blocked` 并写清原因到 `progress.md`，调用 `update_trigger` 将触发器设为 `paused` 避免空转。
