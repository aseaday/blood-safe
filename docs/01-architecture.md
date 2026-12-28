# 01 总体架构与控制路径

## 构建和执行分工

```mermaid
flowchart TD
    M[部署者的 Manifest] --> P[策略解析]
    P --> SDK[Blood SDK 生成器]
    SDK --> B[Blood 编译器与链接器]
    A[不可信业务源码] --> B
    B --> W[不可信 Wasm]
    W --> C[ABI 校验]
    P --> C
    C --> N[原生工作进程]
    C --> H[Hermit Builder]
    H --> E[独立 ARM64 ELF]
    N --> R[Wasmi 与受限宿主导入]
    E --> R
    R --> G[可信 Grant]
    P --> G
    I[可信租户上下文] --> G
    G --> D[按租户查找订单]
```

图中的校验是共享逻辑，实际执行前仍会重复校验。图中的两条运行路径使用各自的实例。Hermit 不从原生进程取得 Grant。

## 模块依赖

| 层 | 输入和输出 | 关键约束 |
|---|---|---|
| [策略](../src/policy.rs) | YAML → Manifest | 拒绝未知字段，解析权限和预算，不信任应用名称作身份 |
| [授权](../src/grant.rs) | Manifest、租户、OrderStore → Grant | 在数据访问点检查状态并扣费 |
| [ABI](../src/abi.rs) | Manifest 与 Wasm → 接口可接受或错误 | SDK、Builder 与运行时使用同一检查 |
| [运行时](../src/runtime.rs) | Wasm、预算、读取回调 → i64 或错误 | 每次新建引擎、Store、Linker 和实例 |
| [库外观](../src/lib.rs) | Grant::run 和 run | 串联时间检查与执行，保留公开入口 |
| [平台适配](../src/main.rs) | 原生服务、子进程和审计 | 可信父进程保有数据源。Hermit 另有[入口](../platform/hermit/src/main.rs) |

原生平台的 libc、rusqlite、serde_json 依赖受 [Cargo 目标条件](../Cargo.toml)约束。Hermit 使用单独的 Cargo 清单和锁文件。跨平台共享逻辑不能无条件导入 Unix、SQLite 或子进程实现。

## 原生服务的一次请求

```mermaid
sequenceDiagram
    participant C as 本地客户
    participant P as 可信父进程
    participant DB as SQLite
    participant W as 工作进程与 Wasmi
    C->>P: 套接字和订单号
    P->>P: 读取对端 UID
    P->>DB: 查询租户绑定
    DB-->>P: 已绑定租户
    P->>P: 签发 Grant 并记录 issued
    P->>W: 清单快照、模块路径、订单号
    W->>W: 设置隔离、校验、装配并执行
    W->>P: READ 加订单号
    P->>P: 检查授权并扣减次数
    P->>DB: 同一句 SQL 检查 UID、租户和订单
    DB-->>P: 金额或缺失
    P->>DB: 写入 orders.read 审计
    P-->>W: 金额或 -1
    W-->>P: DONE 加业务结果
    P->>P: 等待成功退出、撤销 Grant
    P->>DB: 写入 query 审计
    P-->>C: 成功标记和业务结果
```

实际模块可以跳过读取、在启动函数读取或多次请求。未绑定 UID 在签发前被拒绝。错误、超时、协议异常、最后审计失败均不应返回成功结果。详见[平台协议](08-wasm-runtime.md)。

## 四个入口的能力差异

| 入口 | 身份和数据 | 强制停止 | 审计 |
|---|---|---|---|
| Rust 库 | 调用者传入租户和数据源 | fuel 与边界检查 | 调用者负责 |
| 四参数 CLI | 模拟租户和内存订单 | 父进程监督工作进程 | stderr JSON |
| serve / query | 系统 UID 与 SQLite | 父进程监督工作进程 | SQLite 和 stderr |
| Hermit | 内置测试场景和内存订单 | fuel、边界检查、测试机外层超时 | 串口断言，没有服务审计 |

平台差异不能通过复用同一个函数名消除。例如 Hermit 已经能运行同一订单模块，但不具备原生服务的身份认证和审计持久性。

## 变更影响示例

允许读取新资源时，先明确宿主按什么主体查找哪类数据。随后同步更新策略、Grant、ABI、SDK、Builder、原生协议、Hermit 装配和负例。只新增计算逻辑时，优先限制修改范围在应用包与业务测试。增加内核驱动时，检查编译特性和实际链接，保留原有 Wasm 权限。
