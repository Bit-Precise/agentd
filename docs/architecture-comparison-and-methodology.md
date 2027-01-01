# agentd 架构形式化设计、与 Athena 的对标分析及软件工程方法论规范

> **定位**：本文档对标《分布式任务调度系统 Athena 设计文档》与《Athena 全封装流程设计》，一方面从**系统架构、领域模型、状态机、扩展性、分级存储与容灾**六个维度给出 `agentd` 的结构化全景设计；另一方面系统梳理 **Athena 已经考虑而 `agentd` 尚未补齐的关键工程问题**，并沉淀一套可复用的**分布式系统软件工程形式化方法论与规范**。

---

## 一、背景、定位与核心原则对标

### 1.1 问题域的相似与本质差异

| 对比维度 | **Athena（分布式任务调度平台）** | **agentd（跨网络工作区与任务执行平面）** |
| --- | --- | --- |
| **核心使命** | 内网大规模运维/业务工作流（DAG）编排、原子执行与容灾 | 跨异构/NAT 网络的受控隧道（TLS/SSH）、服务暴露与安全远端任务执行 |
| **信任假设** | 数据中心内网可信边界 + 统一网关（Cerberus）鉴权 | **零信任公网边界**：全链路后量子密码认证（`ML-DSA-65` + `X25519/ML-KEM-768`），控制面与数据面职责硬隔离 |
| **核心抽象** | `Job / Topology / Activity`（静态）↔ `*Instance`（运行时） | `Workspace / Node / Group / Route / Policy`（控制面元数据）↔ `Lease / Session / Stream / TaskCall`（运行时） |
| **调度/转发模式** | 内存协程池 + 异步事件驱动（摒弃外置 MQ） | PG `LISTEN/NOTIFY` + 按需 gRPC `Lookup`（TTL 缓存 + 失效广播，摒弃 etcd/Redis/MQ） |
| **最小化依赖原则** | 强依赖仅 RDS + Redis；ES / Bytedoc 为弱依赖 | 强依赖仅 **PostgreSQL**；无 Redis / etcd / MQ，内嵌后量子 CA 与 ACME 客户端 |

### 1.2 agentd 四大核心设计原则

1. **关注点与密钥边界硬隔离（Privilege & Key Separation）**：
   - `agentserver`（控制面）只管状态与策略，**零业务流量**；
   - `agentedge`（公网 HTTP 边缘）无状态多副本，**仅持有** `*.<ws>` 通配证书，禁止消费 join token 或冒充节点；
   - `agentrelay`（有状态纯 Hub）维持节点长连接，**仅持有**自身单域名证书，**零通配私钥**；
   - `agentd`（端侧节点）在 `node.key` 中仅保存本机 32 字节 `ML-DSA-65` seed，提供侧保留本地 `deny` 最终熔断权。
2. **元数据与运行时态分离（Metadata vs. Runtime State）**：
   - 静态配置与成员目录持久化在 PostgreSQL 主表；
   - 高频续约与瞬态路由位置沉淀至租约表（`component_leases`、`node_leases`）及有序事件流（`control_events`）。
3. **无状态控制/边缘 + 有状态极简中继**：
   - `agentserver` 与 `agentedge` 原生多副本水平扩展；
   - `agentrelay` 仅做连接终结、短缓存转发与一跳 `SESSION_RELAY_PEER` 互联，单实例故障可无损迁移。
4. **全链路后量子密码原语（Zero Ed25519 / Zero Classical-Only KEX）**：
   - 内部控制面与 `Relay ↔ Edge` 通道：TLS 1.3 `X25519MLKEM768` + `ML-DSA-65` SPIFFE mTLS；
   - 节点数据面会话：Hybrid `X25519 + ML-KEM-768` + 双向 `ML-DSA-65` Transcript 认证 + ChaCha20-Poly1305；
   - 所有跨跳业务包（`StreamOpen`、`TaskResult`、`ControlMessage`、`RelayCert`、`MembershipCert`）：`ML-DSA-65` 域分离上下文签名。

---

## 二、架构全景与模块职责映射（对标 Athena 四大模块）

```mermaid
flowchart TB
    subgraph Clients["外部访问与端侧节点"]
        Browser["公网浏览器 / Web 控制台"]
        AgentA["agentd (ingress / submitter)"]
        AgentB["agentd (egress / service / executor)"]
    end

    subgraph EdgeLayer["无状态边缘与接入层 (对标 Cerberus)"]
        GW["K8s Gateway / TLSRoute / HTTPRoute"]
        Edge["agentedge x N (无状态, 仅持 *.<ws> 证书)"]
    end

    subgraph ControlLayer["核心控制面 (对标 Athena)"]
        Server["agentserver x N (无状态控制面 / REST / OIDC / ACME)"]
    end

    subgraph DataLayer["中继与执行面 (对标 Sisyphus)"]
        Relay1["agentrelay-1 (有状态 Hub)"]
        Relay2["agentrelay-2 (有状态 Hub)"]
    end

    subgraph Storage["单一强依赖存储"]
        PG[("PostgreSQL (元数据 + 租约 + LISTEN/NOTIFY + 审计)")]
    end

    Browser -->|HTTPS *.<ws>| GW --> Edge
    Browser -->|HTTPS /api/v1 /auth| GW --> Server
    AgentA -->|GET /api/v1/join/candidates| Server
    AgentA <-->|PQ Session + yamux| Relay1
    AgentB <-->|PQ Session + yamux| Relay2
    Relay1 <-->|1-hop SESSION_RELAY_PEER| Relay2
    Relay1 <-->|PQ TLS 1.3 mTLS :8444| Edge
    Edge -->|SESSION_EDGE| Relay2
    Edge <-->|ControlService gRPC (system:edges)| Server
    Relay1 <-->|ControlService gRPC (system:relays)| Server
    Relay2 <-->|ControlService gRPC (system:relays)| Server
    Server <--> PG
```

| 架构层级 | Athena 模块 | agentd 对应组件 | 核心职责与边界 |
| --- | --- | --- | --- |
| **统一入口与边缘鉴权** | **Cerberus** | **Gateway + `agentedge` + `agentserver` REST** | 协议终结、身份认证（OIDC / SPIFFE mTLS / JoinTokenBearer）、租户/服务路由、多副本无状态转发 |
| **核心控制与状态机** | **Athena** | **`agentserver`（Coordinator + ControlGRPC）** | 领域元数据管理、租约与在线视图、路由评估、策略渲染与预检、事件广播、ACME 证书自动化 |
| **执行与转发载体** | **Sisyphus** | **`agentrelay`（转发）+ `agentd` Provider（执行）** | `agentrelay` 承接长连接与 1-hop 路由转发；`agentd` 的 `egress / service / executor` 实际执行网络拨号、本地反代与 AST 校验命令执行 |
| **延时与周期驱动** | **Chronos** | **尚未独立（当前散落于内存循环）** | 成员证书轮换、ACME 续期、租约 GC、`control_events` / `audit_events` 归档清理、长任务超时控制（**重点缺口，见第四章**） |

---

## 三、核心领域模型与形式化状态机

### 3.1 领域模型：静态元数据（Spec）与运行时态（Status / Runtime）分离

```mermaid
erDiagram
    Instance ||--o{ Workspace : owns
    Instance ||--o{ User : authenticates
    Instance ||--o{ Relay : registers
    Instance ||--o{ Edge : registers
    Workspace ||--o{ WorkspaceMember : grants
    Workspace ||--o{ JoinToken : issues
    Workspace ||--o{ Node : contains
    Workspace ||--o{ Group : organizes
    Workspace ||--o{ Route : routes
    Workspace ||--o{ PolicyStatement : governs
    Workspace ||--o{ Service : exposes
    Workspace ||--|| WorkspaceCert : secures
    Node ||--o| NodeLease : "holds (runtime)"
    Relay ||--o| ComponentLease : "holds (runtime)"
    Edge ||--o| ComponentLease : "holds (runtime)"
    Node ||--o{ TaskCall : "executes (runtime)"
```

| 分类 | 实体 | 权威存储 | 变更频度 | 关键不变量（Invariant） |
| --- | --- | --- | --- | --- |
| **静态元数据** | `Workspace`, `Group`, `Route`, `PolicyStatement`, `User`, `WorkspaceMember` | PostgreSQL 主表 | 低（管理面写） | 所有名称满足 RFC 1123 label；Workspace/Group 私钥必须经 `state_key` AES-256-GCM 密封；`routes_version` / `directory_version` 单调递增 |
| **凭据与资产** | `ControlCA`, `WorkspaceCert`, `ACMEAccount`, `JoinToken`, `RelayToken` | PostgreSQL | 低–中 | 一次性令牌仅存 `SHA-256(token)`，事务内 `UPDATE ... WHERE used_at IS NULL` 原子消费；`ControlCA` 与证书私钥密封存储 |
| **运行时态** | `ComponentLease`, `NodeLease`, `ControlEvent`, `OIDCState`, `OIDCSession` | PostgreSQL（TTL 表） | 高（心跳/流转） | `expires_at > now()` 定义唯一存活真源；`control_events.version` 严格全局单调递增 |
| **端侧瞬态** | `Session`, `Stream`, `ExecSession`（`TaskCall`） | `agentrelay` / `agentd` 内存 | 极高 | 仅单节点/单会话局部有效；节点断线或重启后不要求恢复中断的 TCP 流，但任务须按 `(from, call_id)` 幂等去重 |

### 3.2 核心生命周期状态机

#### 3.2.1 节点实例生命周期状态机（Node Lifecycle）

```mermaid
stateDiagram-v2
    [*] --> Unjoined : 生成 node.key (ML-DSA-65)
    Unjoined --> Discovering : agentd join --server <url> <token>
    Discovering --> Probing : GET /api/v1/join/candidates (只读不消费)
    Probing --> Handshaking : 并发测速选最优 Relay (不带 token)
    Handshaking --> Ready : PQ 握手 + 原子消费 token + 收到签名 Welcome
    Handshaking --> Unjoined : TOKEN_* / NAME_TAKEN / BAD_NAME
    Ready --> Reconnecting : 网络抖动 / Relay SHUTDOWN / 超时
    Reconnecting --> Ready : 从 state/relays.json 重连或切换健康 Relay
    Ready --> Removed : Notice(REMOVED) / NOT_A_MEMBER
    Reconnecting --> Removed : NOT_A_MEMBER
    Ready --> Unjoined : agentd leave (删配置保留 node.key)
    Removed --> Discovering : 使用新 Join Token 重新加入
```

#### 3.2.2 原子任务调用状态机（TaskCall Lifecycle — 对标 Athena `ActivityInstance`）

> 当前 `agentd` 的 `TaskCall` 仅覆盖单次 `exec_command` / `write_stdin` 交互，尚未形成像 Athena 那样可持久化、可暂停/恢复/重试/全封装的编排状态机。下图同时标出**现有路径**与**演进目标（虚线语义）**：

```mermaid
stateDiagram-v2
    [*] --> Submitted : submitter 签发 StreamOpen(KIND_TASK)
    Submitted --> PreCheck : Relay 调 ControlService.Lookup 策略预检
    PreCheck --> Rejected : POLICY_DENIED / ROLE_NOT_ALLOWED / TARGET_OFFLINE
    PreCheck --> Dispatched : 通过预检, 本地或 1-hop 投递至 executor
    Dispatched --> Validating : executor 独立验签 + AST 解析 + 本地策略复核
    Validating --> Rejected : BAD_SIGNATURE / POLICY_DENIED (含本地 deny 刹车)
    Validating --> Running : 直接 exec (不经 shell) + Dedup(from, call_id)
    Running --> Yielded : 超出 yield_ms, 返回 session_id 等待 write_stdin
    Yielded --> Running : 收到后续 write_stdin 继续产出
    Running --> Succeeded : 进程退出码 = 0, 签发 TaskResult
    Running --> Failed : 进程退出码 != 0 或超时
    Succeeded --> [*]
    Failed --> [*]
    Rejected --> [*]
```

---

## 四、Gap Analysis：Athena 考虑到而 `agentd` 尚未考虑到的 9 大关键问题

对照两份 Athena 文档，以下是 `agentd` 当前处于 `v1.0` 阶段尚未系统化解决、在规模化与生产运维阶段必然会遇到的问题，按优先级分级列出：

### P0（高危可靠性与运维正确性缺口）

#### 1. 缺「全封装写操作（PreCheck → Execute → PostCheck）」与操作幂等/原子性语义
- **Athena 的做法**（文档二）：把所有高风险变更抽象为三阶段 `EncapsulateTopology`（`PRE_CHECK` → 唯一 `EXECUTE` → `POST_CHECK`），硬性约束各阶段允许的动作类型，并在重试/恢复时明确规定：**只要进入写操作前失败或暂停恢复，必须重新跑 `PRE_CHECK` 以保证检查时效性**；写操作本身必须幂等或通过排他分支绕过，否则显式标记禁止重试。
- **agentd 的现状与盲区**：
  - 端侧 `executor` 目前把所有命令一视同仁为无类型 `argv`，没有区分 **只读（`READ`）**、**前置检查（`PRE_CHECK`）**、**含写操作（`WRITE`）** 与 **后置校验（`POST_CHECK`）**；
  - 控制面高风险写操作（如 ACME DNS-01 签发、批量吊销、Relay 排空切换）缺乏显式的三阶段状态机，例如刚才我们在生产双副本启动时亲历的 **DNSPod `CreateRecord` 并发冲突**，以及 ACME 签发中断后没有结构化 PostCheck 验证证书是否已被所有 Edge 生效。
- **改进建议**：
  1. 在 `agentd` 策略与工具声明中为 `executor` 工具/规则引入 `ops_mode: read | pre_check | write | post_check` 元数据，并对 `write` 类任务默认要求调用方携带幂等键（`idempotency_key` / `call_id`）及可选的人工确认（HITL）或前置检查钩子；
  2. 在控制面对 ACME 签发与证书分发引入 **PostgreSQL Advisory Lock + 三阶段状态机**（`PRE_CHECK` 检查 DNS 凭据与区授权 → `EXECUTE` 写 TXT 并完成签发 → `POST_CHECK` 确认所有在线 Edge 已加载新序列号）。

#### 2. 缺显式的「容灾冻结态（`DISASTER` / Freeze）与跨机房/跨地域切换协议」
- **Athena 的做法**（文档一 §3.2.1 & §6.2）：设计了专门的 `DISASTER` 冻结态和三步 BFC 切流协议——故障时先禁用故障机房（停定时任务、新完成任务落入 `DISASTER` 不再触发下游），等写流量归零切主库，再在备机房恢复推进，杜绝双写脑裂。
- **agentd 的现状与盲区**：
  - 目前多副本 `agentserver` 假设连接同一个单地域 PostgreSQL 主库；如果出现**跨机房主备切换**或**网络分区**，旧机房里的 `agentserver` 副本仍可能持续响应 `Lookup`、消费 `join_token`、触发 ACME 续期或续约旧租约，缺乏「机房级只读/冻结开关（Drain / Freeze Mode）」；
  - `agentrelay` 也缺少显式的 `draining` 状态推进流程（目前只是文档预留，尚未实现管理面一键排空并平滑迁移在线节点）。
- **改进建议**：
  - 为 `agentserver` 增加实例级 `operational_mode: active | draining | frozen`（写入 PG `instance_settings` 並实时广播）：进入 `frozen` 时停止 ACME 续期、停止签发新 token、拒绝写 API，但保持只读查询与现有数据面存活；
  - 落地 `agentrelay` 的 `draining` 状态机：置为 `draining` 后移出 `/api/v1/join/candidates` 与 `Welcome.relays` 推荐首项，并向连在该 Relay 上的节点下发平滑重连 `Notice`，待在线节点数归零后安全下线。

#### 3. 缺独立/统一的「后台调度与生命周期清理机制（对标 Chronos）」
- **Athena 的做法**（文档一 §2.4）：把延时、轮询与定时补偿抽成独立的 `Chronos` 服务（带分片），避免核心调度进程被大量后台定时器拖垮，也避免多副本重复触发。
- **agentd 的现状与盲区**：
  - 多副本 `agentserver` 各自在进程内存里跑 ACME 轮询循环、证书刷新、租约清理等任务——**没有分布式选主（Leader Election）或 PG Advisory Lock**，导致两个副本同时去调 DNSPod API 触发 `DomainRecordExist` 竞态；
  - `control_events`、`audit_events`、`oidc_states`、`oidc_sessions`、`edges`（已销毁 Pod 的历史行，正如我们刚才在 `edges` 表里看到 2 条旧 Pod 残留）目前缺少系统化的 TTL GC 清理机制。
- **改进建议**：
  - 在不引入外部依赖的前提下，利用 PostgreSQL `pg_try_advisory_lock` 实现**单活后台任务调度器（Internal Cron / Sweeper）**：统一承载 ACME 签发/续期、成员证书续期、`edges` 过期 Pod 垃圾回收、`oidc_states`/`control_events` 裁剪，确保任意时刻集群内只有一个副本执行写型后台任务。

---

### P1（规模化扩展与存储治理缺口）

#### 4. 缺「分级存储与冷热数据生命周期治理」
- **Athena 的做法**（文档一 §5）：明确区分 RDS（仅留 60 天热数据）、Bytedoc（7 天大上下文/返回值）、离线归档库（T+1 全量长期保存），防止高频写入撑爆核心关系库。
- **agentd 的现状与盲区**：
  - 所有表（静态元数据 `workspaces/nodes/routes` + 高频追加表 `audit_events/control_events` + 心跳写表 `component_leases/node_leases`）目前全部混在同一个 PostgreSQL 库中，且没有表分区、保留期（Retention）与归档策略；
  - 随 `audit_events` 和 `control_events` 长期增长，不仅会拖慢查询，还会导致 `pg_dump` / `agentserver backup` 体积失控。
- **改进建议**：
  - 明确数据分级契约：`control_events` 仅保留 24h（按版本号水位滚动删除）；`audit_events` 按月分区（PG native range partitioning），热表保留 90 天，超期导出至对象存储（S3/TOS）只读归档；`node_leases` / `component_leases` 与主业务表在连接池上隔离配额，避免心跳抖动影响管理面事务。

#### 5. 缺「确定性分片 / 租户集群拆分路由架构」
- **Athena 的做法**（文档一 §4.1 & §4.2）：通过 **Workspace/Tenant → 物理集群映射表** + **号段编码的 `instance_id`**，让无状态网关（Cerberus）做到 $O(1)$ 确定性路由，无需跨集群广播；并支持单集群内多 Runtime DB 分片（`ShardByID` / `ShardByTriggerID`）。
- **agentd 的现状与盲区**：
  - 目前所有 Workspace 共享单一 PostgreSQL 与全局 `LISTEN/NOTIFY` 通道；如果未来承载上千个 Workspace、数万台设备，单 PG 的 `node_leases` 续约 TPS 和单 `LISTEN/NOTIFY` 通道将成为天花板。
- **改进建议**：
  - 提前在 ID 与协议层面预留 **Cell / Shard 路由能力**：例如将 Workspace 绑定到逻辑 `cell_id`（`agentserver` 集群单元），在 `join_token` 中编码 `cell_id` 前缀（对标 Athena 的号段 ID），使未来前端 Gateway 可以零状态直接把 `/api/v1/join/candidates` 与 Workspace API 确定性路由到对应 Cell。

#### 6. 缺「弱依赖降级矩阵（Degradation Matrix）」
- **Athena 的做法**（文档一 §1.2 & §1.3）：清晰标定每个依赖的强弱级别（RDS/Redis 强依赖；ES/Bytedoc 弱依赖），弱依赖故障时自动降级不影响主链路。
- **agentd 的现状与盲区**：
  - `agentrelay` 和 `agentedge` 已经实现了控制面断连时利用本地缓存继续服务的降级能力，但 **控制面自身对外部依赖（OIDC IdP、ACME CA、DNS Provider、审计写入）的降级策略** 尚未形式化定义（例如：OIDC IdP 宕机时管理员应急 Break-Glass 通路怎么保证？DNS API 限流时退避与告警策略是什么？）。
- **改进建议**：在设计文档中增补《强弱依赖与降级矩阵》，为每个外部依赖明确超时、熔断、降级行为与 Break-Glass 预案。

---

### P2（可观测性、任务治理与人工干预缺口）

#### 7. 缺「长时/复杂任务的人工干预原语与审计闭环」
- **Athena 的做法**（文档一 §3.2）：为任务提供完整的干预矩阵（暂停、恢复、重试、重置、跳过、取消、强制取消），且每种干预严格绑定合法源状态与副作用语义。
- **agentd 的现状与盲区**：
  - `executor` 目前只有 `exec_command` 和 `write_stdin`，缺少**显式取消（Cancel / SIGTERM → SIGKILL）**、**超时策略分层**、**运行中任务列表查询与运维强杀**，以及把端侧 `audit.log` 汇总回控制面可检索审计的能力。
- **改进建议**：为 `executor` 增补 `cancel_session` / `list_sessions` 工具，并在 `TaskResult` 中携带结构化退出原因（正常退出 / 策略拒绝 / 超时 / 人工取消）。

#### 8. 缺「多租户资源配额与背压（Quota & Rate Limiting）」
- **Athena 的做法**（文档一 §1.2 & §4.1）：明确把多租户资源隔离作为一级设计目标，防止单一租户打满数据库或执行池。
- **agentd 的现状与盲区**：
  - 目前单个 Workspace 内的节点数、并发流数、Relay 转发带宽、`ControlService.Lookup` QPS、Join Token 签发频率、ACME 申请频次均缺乏每 Workspace / 每节点的硬配额与令牌桶限流。
- **改进建议**：在 `agentrelay` 侧按 `(workspace, node)` 增加并发流与字节速率限额；在 `agentserver` 侧按 `workspace` 增加 API / Lookup / ACME 配额保护。

#### 9. 缺「组件实例身份清理与可观测性指标体系」
- **现状细节**：在刚才的实测中我们已看到两个直接信号：
  1. `edges` 表中老旧已销毁 Pod 的记录长期残留（需要按租约过期时长自动 GC）；
  2. 缺少统一的 OpenTelemetry / Prometheus 指标契约（目前只有 `agentedge` 暴露了 2 个基础计数，缺少 `agentserver` / `agentrelay` / `agentd` 的延迟分位数、错误码分布、PQ 握手耗时、缓存命中率指标）。

---

## 五、软件工程方法论：面向分布式基础设施的形式化与规范化体系

综合 `agentd` 与 Athena 两套系统的实践经验，提炼出一套可落地的 **8 维软件工程形式化规范**，适用于后续所有新特性设计、评审与演进：

### 规范 1：契约优先（Contract-First & Single Source of Truth）
- **铁律**：禁止先写代码再补文档，也禁止在多处手工复制数据结构。
- **落地标准**：
  - 外部 HTTP API 唯一真源为 OpenAPI 3.0 YAML（`docs/agentserver-*.yaml`），服务端桩代码、客户端 SDK、Web TypeScript 类型与表单元数据**全部由生成器派生**，CI 校验 `git diff` 零漂移；
  - 内部 RPC 与线协议唯一真源为 Protobuf（`proto/agentd/v1/*.proto`），禁止在代码中手写非 Schema 约束的隐式 JSON 协议；
  - 配置文件必须开启严格解码（`KnownFields(true)`）并用独立工具（如 `tools/checkconfig`）在 CI 中校验渲染后的 Helm Manifest。

### 规范 2：Spec（静态元数据）与 Status（运行时态）严格分离
- 借鉴 Kubernetes 与 Athena 的共同范式，所有实体必须显式区分：
  - **Spec（期望状态）**：低频修改、强持久化、受 RBAC 与审计约束、版本单调递增；
  - **Status / Lease（观测与瞬态）**：带 TTL、可重建、高频刷新、允许独立扩缩与裁剪。
- **反模式红线**：禁止把心跳时间戳或高频统计字段直接高频 `UPDATE` 到静态元数据主表，避免行锁争用与 WAL 放大。

### 规范 3：显式有限状态机（Explicit FSM）与非法转移拒绝
- 所有带生命周期的核心实体（Node、JoinToken、Certificate、Relay、TaskCall、Encapsulated Operation）必须用**状态转移表**形式化定义 `(CurrentState, Event) → (Guard, Action, NextState)`：
  - 任何未在表中声明的转移一律视为非法（返回确定错误码并记录审计/日志），严禁靠 `if/else` 散落隐式拼凑状态；
  - 涉及外部副作用的写操作，遵循 Athena 的**三阶段封装范式**：`PRE_CHECK`（只读前置校验）→ `EXECUTE`（唯一幂等写动作）→ `POST_CHECK`（收敛性验证）；
  - 每个状态机必须明确定义 **幂等键（Idempotency Key）** 与 **重试边界**（可自动重试 vs 仅人工确认后重试 vs 禁止重试）。

### 规范 4：密码学与信任边界形式化（Threat Model as Code）
- 每个跨进程接口必须声明四元组：`{Transport, AuthN, AuthZ_Group, Secret_Scope}`：
  - 明确哪些密钥**绝不允许**出现在哪些组件的内存中（如通配私钥绝不进 Relay、节点私钥绝不离端侧）；
  - 明确每条接口的最小权限组（如 `system:relays` vs `system:edges`），并在自动化集成测试中**写死负向越权用例**（验证越权调用必然返回 `PermissionDenied`），防止重构退化。

### 规范 5：强弱依赖分级与故障域隔离（Dependency & Failure-Domain Contract）
- 每个设计文档必须包含《依赖分级与降级表》：
  - **强依赖**：列出单点消除方案、主备切换协议（含冻结态 `FROZEN/DISASTER`）与 RPO/RTO 目标；
  - **弱依赖**：列出超时上限、断路器阈值、缓存兜底时长与降级后的功能边界；
  - 多副本后台任务必须具备**互斥锁 / 租约选主**证明，禁止假设「集群只有一个副本」。

### 规范 6：数据生命周期与容量预算（Retention & Capacity Budget）
- 每张新增数据库表在建表评审时必须同时填报四项属性：
  1. **数据热度分级**（元数据 / 热运行态 / 温日志 / 冷归档）；
  2. **增长速率估算**（按节点数 / QPS 线性公式）；
  3. **TTL 与 GC 机制**（谁清理、多久清理、单批限流多少）；
  4. **分片键与水平扩展路径**（未来突破单库上限时的切分维度，如 `workspace_id` / `cell_id`）。

### 规范 7：确定性端到端仿真验证（Multi-Replica Simulation Harness）
- 单元测试无法暴露分布式并发、跨副本一致性与越权隔离缺陷；必须维护一套可在一分钟内全量运行的**多副本端到端仿真测试**（如 `internal/sim/multi_test.go`）：
  - 覆盖：多副本控制面 + 多副本边缘 + 多实例中继 + 真实 PostgreSQL + 全链路密码握手 + 越权负向测试 + 故障切换/重连测试；
  - 强制开启 `-race` 竞态检测并作为合并门禁。

### 规范 8：架构决策记录（ADR）与 Brand-New 演进纪律
- 每个重大架构取舍（如 Edge/Relay 拆分、全链路 PQC 替换 Ed25519、去除 `join_link` 改动态发现）必须沉淀为结构化取舍表（决策、备选方案、代价、回滚/演进条件）；
- 在 1.0 成型期坚持 **Clean Design（零历史包袱）**，避免过早引入兼容层污染状态机；进入 GA 后则严格执行「协议字段只增不改 + 版本交集协商 + 先控制面后边缘/中继再客户端」的灰度升级协议。

---

## 六、建议的 `agentd` 下一阶段落地路线图（基于本次对标）

| 优先级 | 演进项 | 借鉴自 Athena | 落地范围 |
| --- | --- | --- | --- |
| **P0-1** | **PG Advisory Lock 后台单活调度器**（ACME 签发互斥 + 过期 `edges` / `oidc_states` / `control_events` 自动 GC） | Chronos + 并发防重 | `internal/control/`, `internal/store/` |
| **P0-2** | **Relay `draining` 排空与 `agentserver` `frozen` 容灾冻结态** | `DISASTER` 冻结态 + BFC 切换 | `internal/control/`, `docs/agentserver-openapi.yaml` |
| **P0-3** | **`executor` 操作分类（`read / pre_check / write / post_check`）与任务取消原语** | 全封装三阶段流程 | `proto/agentd/v1/wire.proto`, `internal/task/`, `internal/policy/` |
| **P1-1** | **`audit_events` 分区与归档策略 + 数据保留期配置** | RDS/Bytedoc/离线分级存储 | `internal/store/migrations/`, `internal/control/config.go` |
| **P1-2** | **多租户限流与配额（流数 / Lookup QPS / ACME 频次）** | 多租户资源隔离 | `internal/relay/`, `internal/control/` |
| **P1-3** | **Prometheus 指标与 OpenTelemetry Trace 统一埋点** | 生产可观测性 | `cmd/agentserver`, `cmd/agentrelay`, `cmd/agentedge` |
