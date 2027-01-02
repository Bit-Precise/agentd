# agentd 架构设计文档

- 版本：v1.0（Brand-New 架构基线）
- 日期：2027-01-01
- 配套规范：
  - 线上协议与状态机：`docs/protocol.md`、`proto/agentd/v1/wire.proto`
  - 客户端实例配置参考：`docs/agentd-config.yaml`
  - 管理面与接入 API：`docs/agentserver-openapi.yaml`（Instance Admin）、`docs/agentserver-user-openapi.yaml`（User Workspace）、`docs/agentserver-join-openapi.yaml`（Join Discovery）

目录

1. [概述](#1-概述)
2. [核心概念与术语](#2-核心概念与术语)
3. [整体架构与流量拓扑](#3-整体架构与流量拓扑)
4. [组件与角色设计](#4-组件与角色设计)
5. [域名、证书、路由与策略](#5-域名证书路由与策略)
6. [接口与协议规范](#6-接口与协议规范)
7. [安全模型与后量子认证授权](#7-安全模型与后量子认证授权)
8. [管理面 RBAC、配置与运维](#8-管理面-rbac配置与运维)
9. [后续扩展方向](#9-后续扩展方向)
- [附录 A：SSH 可行性研究](#附录-assh-可行性研究)

---

## 1. 概述

### 1.1 定位与解决的问题

**agentd**（agent daemon）将用户分散在不同网络（家庭、校园、公司、云端）中的设备与 AI Agent 连接成一个**按域名寻址、面向连接与任务的私有网络**。每个 `agentd` 实例归属于一个 `workspace`，按角色提供或消费能力；同一台设备可以运行多个彼此隔离的实例，分别加入不同的 `workspace`。

它核心解决两类问题：

- **跨内网互联**：多台设备位于不同 NAT 与防火墙后，既无稳定公网 IP，也无需配置传统三层 VPN 即可互访 TLS/HTTPS 服务与 SSH。
- **AI Agent 远程能力调用**：让本机上的 AI Agent（如 Claude Code、Codex）以受控、可审计的方式调用另一台机器上的本地工具、登录态与网络位置。

agentd 不是三层组网工具（不分配虚拟网段、不路由任意 IP/CIDR）：经由 agentd 网络转发的对象严格限定为**带 SNI 的 TLS 连接**、**SSH 连接**与**Codex 形态的任务（tool call）**。唯一出现 IP 的环节是 `ingress` 内置 DNS 在 TUN 模式下为需要转发的域名分配的 fake-IP。

### 1.2 四类组件职责一览

系统采用职责彻底解耦的四组件架构，控制面、HTTP 边缘面与节点长连接中继面各自独立部署、独立扩缩、证书严格隔离：

| 组件 | 进程形态 | 核心职责 | 持有的敏感 TLS 私钥（内存） |
| --- | --- | --- | --- |
| **`agentserver`** | 无状态多副本（后端共享 PostgreSQL） | 控制面与管理平台：Workspace、用户与 RBAC、成员目录、分组与成员证书、路由表、策略渲染与预检、ACME DNS-01 证书签发、节点/组件租约与事件广播；**不承载任何业务数据流量** | PostgreSQL 内由 `state_key` AES-256-GCM 密封保存全量密钥 |
| **`agentedge`** | 无状态多副本（可水平扩缩） | 独立 HTTP 服务边缘：终结 `*.<ws>` 公网与成员 HTTPS、执行服务策略与边缘鉴权、经单向 `SESSION_EDGE` 会话将 HTTP/1.1 反向代理至目标 Relay；**不接收 `agentd` 长连接** | **仅持有** Workspace 通配证书 `*.<ws>` |
| **`agentrelay`** | 独立有状态实例池（各持唯一身份与精确域名） | 纯 Hub 节点接入与数据转发：维持 `agentd` 节点长连接、终结节点控制流、按控制面答案执行本机或跨 Relay（`SESSION_RELAY_PEER` 一跳）转发、为 `agentedge` 交付服务流、提供 STUN 反射 | **仅持有**自身单域名证书（如 `relay-1.<domain>`），**零 Workspace 通配私钥** |
| **`agentd`** | 客户端守护进程 + CLI（macOS / Linux / Windows） | 设备端节点：按启用角色充当消费侧（`ingress`、`submitter`）和/或提供侧（`egress`、`service`、`executor`）；仅与当前主 Relay 维持一条数据面长连接 | 仅本机 ML-DSA-65 节点私钥（`node.key`，32 字节 seed，0600），**零公网域名私钥** |

### 1.3 四条典型端到端链路

以下以示例 workspace `home`（基础域名 `home.agentsrv.example.com`）为例，假设存在两个控制面副本（`agentserver-1/2`）、两个无状态边缘副本（`edge-1/2`）和两个中继实例（`relay-1`、`relay-2`），其中 `laptop` 连在 `relay-1`，`dorm`、`homepc`、`office` 连在 `relay-2`：

| 设备 | 实例名 | 所在 Relay | 角色 | 能力说明 |
| --- | --- | --- | --- | --- |
| 笔记本 | `laptop` | `relay-1` | `ingress`、`submitter` | 浏览器 TLS 与 `ssh` 经 `ingress` 入网；AI Agent 经 MCP / CLI 发起任务 |
| 宿舍台式机 | `dorm` | `relay-2` | `egress` | 作为校园网出口访问 `course.ucas.edu.cn` 与校内 SSH 主机 |
| 家中台式机 | `homepc` | `relay-2` | `service` | 暴露 `https://nas.home.agentsrv.example.com`（本机 `:8080`）与 `homepc.home.agentsrv.example.com:22` |
| 公司台式机 | `office` | `relay-2` | `executor` | 接收任务并执行本机已登录的 `lark-cli` 等白名单命令 |

四条链路如下：

1. **浏览器访问内网站点（跨 Relay Egress）**：`laptop` 的 `ingress` 嗅探 TLS ClientHello 得到 SNI `course.ucas.edu.cn`，查分流表得知需交下一跳（不知道出口是谁），签名 `Open` 发给 `relay-1`。`relay-1` 验签并调用 `agentserver` 的 gRPC `Lookup`（带 TTL 缓存），拿到目标出口 `dorm` 及所在中继 `target_relay = relay-2`。`relay-1` 经 `SESSION_RELAY_PEER` 一跳转给 `relay-2`，再送达 `dorm`。`dorm` 独立验签、校策略、复核 SNI 一致后在校园网内拨号。TLS 在浏览器与目标站点间端到端加密。
2. **访问 Workspace HTTP 服务（公网或成员经 `agentedge`）**：
   - **公网浏览器**访问 `https://nas.home.agentsrv.example.com`：经网关负载均衡进入任意 `agentedge` 副本，按 SNI 用内存中的 `*.home.agentsrv.example.com` 通配证书终结 TLS；`agentedge` 调 `Lookup` 确认服务允许 `public`（`*`）并取得 `target = homepc`、`target_relay = relay-2`，经单向 `SESSION_EDGE` 会话将 HTTP/1.1 反向代理经 `relay-2` 送到 `homepc`，`homepc` 再反代到 `127.0.0.1:8080`。
   - **成员 `laptop`** 经 `agentd` 访问同一域名：`laptop` 把流交给 `relay-1`，`relay-1` 通过后量子 TLS 1.3（`X25519MLKEM768` + `ML-DSA-65` SPIFFE 双向 mTLS）通道将权威成员身份转交任意 `agentedge` 副本（兼容 ClusterIP 负载均衡），`agentedge` 鉴权并注入 `X-Agentd-Peer` / `X-Agentd-Peer-Key` 后经 `SESSION_EDGE` → `relay-2` → `homepc` 交付。
3. **跨 Relay SSH 登录**：`laptop` 执行 `ssh homepc.home.agentsrv.example.com`（经 `ProxyCommand agentd connect %h %p` 或 TUN Fake-IP），打开 `proto: ssh` 流；`relay-1` 查控制面得知目标在 `relay-2` 且预检通过，经 `SESSION_RELAY_PEER` → `relay-2` → `homepc`，`homepc` 验签并校策略后直通本机 `:22`。
4. **跨 Relay AI Agent 任务执行**：`laptop` 上的 AI Agent 调用 `submitter` 暴露的 MCP 工具 `office__exec_command`。`laptop` 对整个 Codex `function_call` 与目标 `office` 签名；经 `relay-1` → `relay-2` → `office`，`office` 验签、解析命令 AST、匹配 argv 前缀策略后不经 shell 直接执行，并对 `function_call_output` 签名返回。

### 1.4 非目标

- 不分配虚拟局域网 IP，不经 agentd 网络转发任意三层 IP 协议或 UDP（TUN 模式下非 53 / 非命中规则的 443 UDP 全部原样直通）。
- 不转发明文 HTTP，也不转发 TLS 与 SSH 以外的通用 TCP 协议。
- 不做移动端客户端。

---

## 2. 核心概念与术语

| 术语 | 定义 |
| --- | --- |
| **`agentserver`** | 无状态多副本控制面与管理平台，状态持久化在 PostgreSQL：管理域名、DNS/ACME/OIDC 提供方、全局用户、Workspace、成员目录、分组与组密钥、Workspace 密钥、成员证书、路由表、策略、服务注册、ACME 证书、组件租约与审计事件。对外提供 REST/Web 管理面、Join Discovery 与面向内部组件的后量子 gRPC `ControlService`。 |
| **`agentedge`** | 无状态多副本 HTTP 服务边缘：终结 `*.<ws>` 公网与成员 HTTPS、执行服务策略、经单向 `SESSION_EDGE` 内部会话向目标 Relay 转发 HTTP/1.1。仅在内存持有 Workspace 通配证书，不接收 `agentd` 长连接。 |
| **`agentrelay`** | 独立有状态节点接入与数据转发中继：维持 `agentd` 节点的后量子加密会话（Hybrid `X25519 + ML-KEM-768` + 双向 `ML-DSA-65` + `yamux`）、终结控制流、缓存控制面答案、执行本机与跨 Relay（`SESSION_RELAY_PEER` 一跳）转发、承接 `agentedge` 的 `SESSION_EDGE` 投递、提供 STUN 反射。仅持有自身单域名证书，不持有任何 Workspace 通配私钥。 |
| **`agentd`** | 运行在用户设备上的守护进程与 CLI。一台设备可运行多个实例，各归属一个 Workspace，拥有独立的实例目录、`ML-DSA-65` 密钥、配置、socket 与会话。 |
| **`workspace`** | 租户与信任边界。拥有唯一名称、基础域名（由所选实例域名与名称生成，如 `home.agentsrv.example.com`）以及一对 `ML-DSA-65` Workspace 密钥（公钥是成员唯一钉住的信任根）。 |
| **`node key`（节点密钥）** | 每个 `agentd` 实例本机生成的 `ML-DSA-65`（FIPS 204）静态密钥对（私钥 32 字节 seed 存在 `node.key` 权限 0600，不离开设备；公钥 1952 字节、base64url 2603 字符）。用于会话双向认证及签发 `Open`、任务与输出，全链路零 Ed25519。 |
| **`ControlService`（控制面 gRPC）** | `agentrelay` / `agentedge` 与 `agentserver` 之间的内部协议（HTTP/2 + Protobuf），运行在 TLS 1.3 `X25519MLKEM768` 之上，采用 Kubernetes 风格的 `ML-DSA-65` 认证（mTLS 或短期 Bearer）与 `system:relays` / `system:edges` 硬隔离授权。 |
| **`Lease` 与 `Watch`** | 控制面多副本一致性的两个基础机制：`Lease` 持久化 Relay/Edge 存活及在线 `node_key → relay_name` 位置；`Watch` 基于 PostgreSQL `LISTEN/NOTIFY` 与全局单调递增版本号向组件增量推送证书、失效、名册与控制消息。 |
| **`RelayCert`（Relay 证书）** | `agentserver` 用某 Workspace 的 `ML-DSA-65` 私钥为 `(relay, workspace)` 签发的短期证书（含 Relay 公钥、名称、transport URL、STUN 地址、有效期），供成员仅凭钉住的 `workspace.public_key` 认证合法 Relay。 |
| **`MembershipCert`（成员证书）** | 由组密钥或 Workspace 密钥签发给成员的短期证书 `{成员公钥, 签发者公钥, workspace, role_caps, 有效期}`。成员开流时随 `StreamOpen.certs` 出示，接收方据此把组/Workspace 公钥纳入请求方身份集合，无需分发额外 CA 文件。 |
| **`route table`（路由表）** | 存于 `agentserver` 的 Workspace 级路由规则 `(源, 协议, 域名模式) → 目的节点 / direct / reject`。仅在控制面评估，不直接下发给消费侧。 |
| **`ingress routes`（分流表）** | `agentserver` 按节点从路由表渲染给 `ingress` 的投影 `(协议, 域名模式) → via / direct / reject`（默认不含目的节点），使 `ingress` 无需知晓出口即可完成分流。 |
| **`policy`（策略）** | 唯一的授权抽象，提供侧节点执行的统一形态为 `(public_key \| "*", allow \| deny, target)`。显式 `deny` 优先、其余取 `allow` 并集、默认拒绝；控制面预检与提供侧执行共享同一份策略。 |
| **`policy_source`（策略来源）** | 提供侧各角色独立配置的策略权威来源：`local`（默认，本地文件权威并上报控制面供预检）或 `server`（接受控制面渲染下发，本地 `deny` 仍作为刹车生效）。 |
| **`transport`（传输）** | 向上层提供可靠有序双向字节流的物理承载：节点/服务间为 `ws`（默认）、`xhttp`、`httpupgrade`（均走 HTTPS 外观）；可选扩展为节点间 `p2p`（UDP 上的 QUIC）。 |
| **`elevator`（特权助手）** | 与 `agentd` 同二进制、仅在 TUN 模式按需安装的系统特权组件，只负责创建 TUN 设备、配置路由与系统 DNS 并将设备交付非特权 `agentd` 主进程，绝不执行业务命令。 |
| **`task`（任务）** | 一次 Codex 形态的 tool call（`function_call` 进、`function_call_output` 出），经 `task` 流由 `submitter` 发往 `executor` 执行并签名返回。 |

### 2.1 实例标识：`agentd://` URI

每个 `agentd` 实例拥有两个等价的 `agentd://` URI：

| 形式 | 示例 | 性质 |
| --- | --- | --- |
| **密钥形式** | `agentd://<2603字符ML-DSA-65公钥>` | 身份主键。authority 为节点 `ML-DSA-65`（1952 字节）公钥的无填充 base64url 编码（2603 字符），无 `.`、无 path；跨 Workspace 全局唯一、抗量子伪造。 |
| **名字形式** | `agentd://home.agentsrv.example.com/laptop` | 人类可读别名。authority 为 Workspace 基础域名，path 为实例名；由 `agentserver` 目录映射到当前公钥。 |

规则约定：

- 实例名、Workspace 名与服务名均遵循 RFC 1123 hostname label 规则（小写字母、数字、连字符，不以连字符起止，最长 63 字符；因 MCP 工具名 `<executor>__<tool>` 受客户端 64 字符限制，建议实例名不超过 32 字符）。实例名与服务名在 Workspace 内共用唯一名字空间；`group` 为保留名。
- 组与 Workspace 同样拥有两种 URI：如 `agentd://home.agentsrv.example.com/group/pc` 与 `agentd://home.agentsrv.example.com/`，其密钥形式均为 `agentd://<公钥>`。
- 线上协议一律传递 1952 字节原始 `ML-DSA-65` 公钥；策略执行严格匹配公钥，从不按名字授权。同 Workspace 内配置与 CLI 可简写短名（如 `laptop`），日志打印名字与短指纹前缀。
- 服务对外按应用协议命名（`https://nas.home.agentsrv.example.com`、`ssh homepc.home.agentsrv.example.com`），不使用 `agentd://`。

---

## 3. 整体架构与流量拓扑

### 3.1 系统全景拓扑图

```
                            ┌──────────────────────────────────────────────────────────┐
                            │                    Gateway / Ingress                     │
                            │  HTTPRoute:  admin / user / join ──► agentserver         │
                            │  TLSRoute:   *.*.agent.<domain>  ──► agentedge (通配均衡)  │
                            │  TLSRoute:   relay-1.<domain>    ──► relay-1 (精确匹配)    │
                            │  TLSRoute:   relay-2.<domain>    ──► relay-2 (精确匹配)    │
                            └───────┬───────────────────────┬───────────────┬──────────┘
                                    │ HTTPS REST            │ HTTPS (SNI)   │ HTTPS (WS/XHTTP/UP)
                                    ▼                       ▼               │
                 ┌──────────────────────────────────┐  ┌──────────────────┐ │
                 │  agentserver-1  /  agentserver-2 │  │ edge-1 / edge-2  │ │
                 │  (无状态多副本控制面)              │  │ (无状态 HTTP 边缘) │ │
                 │  • Web REST / Join / OIDC        │  │ • 仅持 *.<ws> 证书 │ │
                 │  • gRPC ControlService (PQC)     │  │ • 公网/成员反代    │ │
                 │  • ACME DNS-01 / 策略渲染 / 预检  │  └────────┬─────────┘ │
                 └────────┬───────────────▲─────────┘           │           │
                          │ SQL + LISTEN  │ gRPC (TLS 1.3       │ SESSION_  │
                          ▼   / NOTIFY    │ X25519MLKEM768 +    │ EDGE      │
                 ┌──────────────────┐     │ ML-DSA-65 AuthN/Z)  │ (单向拨号) │
                 │    PostgreSQL    │     ├─────────────────────┤           │
                 │  (实体/密钥盒/    │     │                     ▼           ▼
                 │   Lease/审计/版本号)│    │    ┌────────────────────────────────────┐
                 └──────────────────┘     │    │  relay-1 (精确域名, 纯 Hub)          │
                                          ├───►│  • 仅持自身单域名 TLS 证书            │
                                          │    │  • 终结节点会话与控制流               │
                                          │    └───────┬──────────────────▲───────────┘
                                          │            │                  ║ SESSION_RELAY_PEER
                                          │            │ PQ Session+yamux ║ (跨 Relay 一跳转发)
                                          │            ▼                  ▼
                                          │    ┌──────────────┐  ┌────────────────────────────┐
                                          └───►│ laptop       │  │ relay-2 (精确域名, 纯 Hub)  │
                                               │ ingress      │  │ • 仅持自身单域名 TLS 证书    │
                                               │ submitter    │  │ • 终结节点会话与控制流        │
                                               └──────────────┘  └──┬──────────┬──────────┬───┘
                                                                    │          │          │
                                                             ┌──────▼───┐ ┌────▼─────┐ ┌──▼──────┐
                                                             │ dorm     │ │ homepc   │ │ office  │
                                                             │ egress   │ │ service  │ │ executor│
                                                             └──────────┘ └──────────┘ └─────────┘
```

### 3.2 三层协议分工

系统内三类通信链路严格分层，互不混用：

| 链路 | 协议栈 | 传输与认证机制 | 原因 |
| --- | --- | --- | --- |
| **管理面与 Join 发现**（Web / CLI / `agentd join` → `agentserver`） | HTTPS REST + OpenAPI 3 | 标准 TLS + OIDC Bearer / Admin Token / 一次性 `JoinTokenBearer` | 面向浏览器控制台、运维脚本、自动化工具与 CI |
| **控制面内部**（`agentrelay` / `agentedge` → `agentserver`） | **gRPC（HTTP/2 + Protobuf）** | **TLS 1.3 `X25519MLKEM768` + `ML-DSA-65`**（直连/`TLSRoute` 走 mTLS，七层 `GRPCRoute`/CDN 走短期签名 Bearer） | 复用 Protobuf 消息（含二进制密钥/签名/PEM）、原生 Unary 负载均衡 + Server-Streaming `Watch`、后量子安全与 K8s 风格权限硬隔离 |
| **数据面与节点接入**（`agentd → Relay`、`Edge → Relay`、`Relay ↔ Relay`、`agentd ↔ agentd`） | **PQ Session（Hybrid `X25519 + ML-KEM-768`）+ `yamux`**（跑在 `ws` / `xhttp` / `httpupgrade` / `p2p` 之上） | 外层 TLS 1.3（自动 `X25519MLKEM768`）+ 内层 Hybrid `X25519 + ML-KEM-768` 密钥交换 + 双向 `ML-DSA-65` 认证 + `ML-DSA-65` 流/任务签名 | 任意 TCP/TLS/SSH 字节流多路复用、可穿 CDN 与复杂防火墙、全链路后量子抗窃听且端到端来源不可伪造 |

### 3.3 四类端到端流量路径

以 `laptop` 连在 `relay-1`，`dorm` / `homepc` / `office` 连在 `relay-2` 为例：

| 流量类型 | 端到端路径 | 关键机制 |
| --- | --- | --- |
| **1. 公网 HTTP 服务** | `公网浏览器 → Gateway(TLSRoute) → 任意 agentedge → relay-2 → homepc:8080` | Edge 终结 `*.<ws>` TLS，调 `Lookup` 确认允许 `public` 并获取 `target_relay = relay-2`，经单向 `SESSION_EDGE` 投递 |
| **2. 成员 HTTP 服务** | `laptop → relay-1 → 任意 agentedge → relay-2 → homepc:8080` | `relay-1` 经受信任通道将认证后的成员公钥/名字转交 Edge；Edge 鉴权并注入 `X-Agentd-Peer*` 后经 `SESSION_EDGE` 投递 |
| **3. 成员非 HTTP 流量**（SSH / Egress / AI Task） | `laptop → relay-1 ══(SESSION_RELAY_PEER)══► relay-2 → dorm / homepc / office` | 若双方同 Relay 则本地拼接；若跨 Relay 则由源 Relay 按 `target_relay` 经一跳 `SESSION_RELAY_PEER` 转发，不经过 Edge |
| **4. 控制面同步与管理** | `Web/CLI → REST → 任意 agentserver ↔ PostgreSQL`；`Relay/Edge → gRPC → 任意 agentserver`；`agentd ↔ 主 Relay (流 1)` | PostgreSQL `Lease` 维护在线位置，`LISTEN/NOTIFY` + 版本号驱动所有副本的 `Watch` 实时推送 |

### 3.4 连接模型与三段式转发

每个 `agentd` 实例仅与当前主 `agentrelay` 维护**一条长连接会话**（开启可选 P2P 时可额外建立到对端节点的直连会话）：

1. **Transport 层**：将 WebSocket、XHTTP 或 HTTP Upgrade 抽象为一条可靠有序的双向字节流。
2. **后量子加密会话层（PQ Session）**：在字节流上运行 Hybrid **`X25519 + ML-KEM-768`**（FIPS 203）前向保密密钥交换 + 双向 **`ML-DSA-65`**（FIPS 204）Transcript 签名认证 + HKDF-SHA256 + ChaCha20-Poly1305（prologue `agentd/pq/v1`），即便经过 CDN 终结外层 TLS，内层通道仍具备端到端后量子保密与双向认证。
3. **yamux 多路复用层**：在加密通道内复用两类双向流：
   - **控制流（Stream 1，每会话一条）**：在 `agentrelay` 终结。节点发出的控制消息由 Relay 附带已认证的节点公钥，通过 gRPC `ReportNodeMessage` 转交 `agentserver`；`agentserver` 发往节点的控制消息（`Welcome`、`Update`、`PolicyUpdate`、`Notice` 等）一律封装在由 **Workspace `ML-DSA-65` 私钥签名的 `Signed` 信封**内，经 `Watch` (`Deliver`) 下发给 Relay 并原样送达节点。因此 Relay 无法伪造控制面下发的任何策略、目录或证书。
   - **数据流（`tcp`、`task`）**：双方均可开流，每条流拥有独立窗口流控、按方向半关闭（FIN）与异常重置（RESET）。

**三段式转发模型**：

1. **消费侧判断**：`ingress` 查本地分流表，判定连接是直连、拒绝还是交下一跳（`via`）；交下一跳时构造并签名 `Open`（`to` 为所连主 Relay 公钥，不含出口节点），附带成员证书开流并立即流水线发送首段数据（如 ClientHello），无需等待 Ack。
2. **服务端选路与预检**：主 Relay 本地验签、核对 `from` 与会话身份及防重放窗口，再调 gRPC `Lookup`（答案按 TTL 缓存）。`agentserver` 按路由表/服务表选出目标节点及其所在 `target_relay`，核对双方角色上限，并用目标节点的策略做预检。通过后 Relay 依据目标在本地或远端选择本地投递或一跳 `SESSION_RELAY_PEER`（HTTP 服务则转交 `agentedge`）。
3. **提供侧终审与执行**：目标节点独立验签、核对 `to`（合法 Relay / Edge / 自身）与防重放、验证成员证书、执行最终本地/受管策略，通过后拨号或执行并回 `Ack`（含 `responder` 供决策日志记录）。

**一条跨 Relay TLS 连接的完整生命周期（`laptop` 访问 `course.ucas.edu.cn`）**：

1. 浏览器查 DNS；TUN 将 UDP/TCP 53 重定向给 `ingress` 内置 DNS。该域名在分流表判为 `via`，内置 DNS 返回确定性 fake-IP 并剥离 HTTPS/SVCB 记录。
2. 浏览器连向 fake-IP:443 进入 TUN。`ingress` 在 200 ms / 16 KiB 预算内按 TLS record 长度累积完整 ClientHello，提取 SNI `course.ucas.edu.cn` 并确认与 fake-IP 映射一致。
3. `ingress` 签名 `Open(kind=tcp, proto=tls, domain=course.ucas.edu.cn, port=443, from=laptop, to=relay-1)`，附成员证书在会话上开流并紧跟发送已缓存的 ClientHello。
4. `relay-1` 验签并查缓存 / 调 `Lookup` 得到 `{target: dorm, target_relay: relay-2}`，经 `SESSION_RELAY_PEER` 开流转给 `relay-2`；`relay-2` 校验对端 Relay 名册与签名后投递至本地在线的 `dorm`。
5. `dorm` 验签、验证成员证书、匹配 egress 策略后在校园网内解析并拨号 `:443`，回 `Ack`；复核首段 ClientHello 的 SNI 与头部域名完全一致后进入双向透传。任一端关闭映射为 `CloseWrite` 半关闭，异常映射为 `Reset()`。

### 3.5 实例接入与生命周期

接入（`agentd join --server <url> <token>`）将一个新实例的 `ML-DSA-65` 公钥登记进指定 Workspace 目录，全程无账号密码、无长期 Bearer 凭据，仅使用一次性 Join Token 与 Workspace 公钥信任根：

```
管理员      ── Web 控制台 / REST API：签发 Join Token ────────────────────► agentserver
管理员      ◀── 一次性 <join-token> ─────────────────────────────────────── agentserver
管理员      ······· 带外传递（复制 / 二维码 / stdin）·······► 新设备
agentd      ── GET /api/v1/join/candidates (Bearer <join-token>, 只读不消费) ─► agentserver
agentd      ◀── {workspace, workspace_public_key, relay_candidates[]} ──── agentserver
agentd      ── 并发探测各候选 Relay：/.well-known/agentd?workspace=<base> (用 workspace_public_key 验签并测延迟)
agentd      ── 选择最优 Relay，发起 PQ 握手消息 1 {X25519+ML-KEM-768, 时间戳, 节点公钥, join_token, 建议名, ML-DSA-65 签名} ──► 选定 Relay
                                                                           Relay ── gRPC Lookup(join) ──► agentserver
                                                                           事务内原子校验并消费 token、登记目录、签发 Welcome
                                                                           Relay ◀── 节点元数据 + 签名 Welcome ── agentserver
agentd      ◀── PQ 握手消息 2 {X25519+ML-KEM-768 密文, OK, 会话 ID, 两个名字, 角色上限, ML-DSA-65 签名} ───────── 选定 Relay
agentd      ── 开流 1（控制流）────────────────────────────────────────────► 选定 Relay
agentd      ◀── 签名 Welcome（分流表/服务表/目录/executor/成员证书/relays/edges）── 选定 Relay
agentd      ── Advertise（服务/executor/policy_sources/自管策略）──────────► 选定 Relay ── ReportNodeMessage ──► agentserver
其他成员    ◀── 签名 Update（新成员上线）────────────────────────────────── 各自 Relay ◀── Watch(Deliver) ────── agentserver
```

关键安全与边界性质：

- **只读探测与原子消费**：`GET /api/v1/join/candidates` 只做只读查询、不消费令牌；Relay 探测不携带令牌。直到正式握手时，`agentserver` 在 PostgreSQL 事务内原子消费一次性令牌（只存 SHA-256 哈希），并发重放或提交到其他 Relay 必定返回 `TOKEN_USED`，绝不产生重复成员。
- **唯一信任根**：实例本地只钉住 `workspace.public_key`，用于校验所有 `RelayCert`、全部控制消息的 `Signed` 信封以及 Workspace 成员证书。
- **后续重连**：不再携带 Join Token；Relay 调 `Lookup(node)`（带缓存）验证公钥身份，已被移除的节点收到 `NOT_A_MEMBER` 并停止重连。

生命周期操作（通过 Admin API `/api/v1/admin` 或具备权限的 User API `/api/v1`）：

| 操作 | 效果 |
| --- | --- |
| **改名** | 更新目录并广播 `Update`；所有策略按公钥匹配，授权不受改名影响。 |
| **调整角色上限** | 更新目录并广播 `RelayInvalidate`，Relay 立即清缓存，越权开流与 `Advertise` 即时被拒。 |
| **吊销节点** | 标记状态并推送 `RelayInvalidate` + 成员证书吊销记录，目标 Relay 立刻关闭其会话；其他节点本地规则若引用该旧公钥，在 `agentd status` 中告警。 |
| **换机 / 轮换密钥** | 移除旧节点后重签 Join Token 重新接入；新设备获得新公钥，必须重新被提供侧显式信任。 |
| **主动退出** | `agentd leave` 通知控制面注销自身、清理本地 Workspace 配置，保留 `node.key`。 |
| **Relay 排空 / 切换** | 管理员将某 Relay 置为 `draining`，控制面将其移出候选列表并推送更新，`agentd` 自动平滑切至池中其他健康 Relay。 |

### 3.6 关键设计取舍

| 取舍维度 | 决策 | 理由 |
| --- | --- | --- |
| **Edge 与 Relay 是否合并** | 彻底拆分独立 `agentedge` 与纯 `agentrelay` | 公网通配 HTTPS 需要无状态多副本水平扩展，而节点长连接依赖唯一密钥的有状态 Relay；拆分后 Workspace 通配私钥绝不落入任何 Relay，缩小攻击面。 |
| **控制面内部通信** | gRPC（Unary + `Watch` + `Lease`）+ PG `LISTEN/NOTIFY` | 彻底消除单机内存会话状态，使 `agentserver` 原生支持多副本高可用，无需引入 etcd/Redis。 |
| **控制面认证算法** | Go 1.27 原生 `X25519MLKEM768` + `ML-DSA-65`（K8s 范式） | 零第三方密码依赖即可抵御量子「先截获后解密」与签名伪造，并按 `system:relays` / `system:edges` 实现最小权限硬隔离。 |
| **Relay 本地状态** | 按需 gRPC `Lookup` + TTL 缓存 + `RelayInvalidate` | 路由与策略判定只存于 `agentserver` 一处，不维护复杂全量快照同步；控制面短暂波动时已缓存条目继续服务。 |
| **域名识别顺序** | SNI 嗅探优先，Fake-IP 仅覆盖服务域名与 `via` 域名 | 非转发流量保持真实 DNS 与真实 IP；内网私有域名与无 SNI 的 SSH 依靠确定性 Fake-IP 映射工作。 |
| **节点间流安全** | 两跳后量子加密会话（Hybrid `X25519 + ML-KEM-768`）+ `ML-DSA-65` 流/任务签名（不做节点间二次加密） | 保留首段数据流水线、避免双重加密开销，同时保证全链路零 Ed25519、任何中间组件均无法伪造发起方或篡改任务/输出。 |
| **独立 Relay 接入与部署拆分** | `agentrelay` 与 `agentserver` 彻底拆分部署；Relay 先在控制面经 Domain Ready 门禁创建并签发一次性绑定 Token，再由独立 `agentrelay` 持 Token 注册并收齐证书后放量 | 多云/多地域按需增删 Relay，无需改动中心控制面；杜绝共享 Bootstrap Token 越权注册及未配置域名/证书的 Relay 污染候选池。 |
| **持久化异步任务系统** | PostgreSQL `async_jobs` 队列表（`SKIP LOCKED` + Lease + 三阶段状态机），不引入 Redis/MQ | 解决多副本 `agentserver` 并发执行 Provider 校验、ACME DNS-01 签发、DNS 记录增删改与后台 GC 的竞态与重启丢任务问题，同时保持单一 PG 依赖。 |
| **数据库 Schema 管理** | 单一幂等 `schema.sql`（`CREATE TABLE/INDEX IF NOT EXISTS`），不维护增量 migration 表 | 启动时在 PG advisory lock 事务中原子确保表结构就绪，零历史包袱、新环境即开即用。 |
| **策略权威来源** | 提供侧按角色二选一（`local` / `server`）+ 本地 `deny` 刹车 | 小规模部署可完全自治，大规模部署可集中渲染，同时保留设备持有者的最终熔断权。 |
| **成员分组判定** | 短期成员证书随 `StreamOpen` 出示，不在节点展开成员列表 | 成员进出组不触发全网策略重渲染，且授权判定与传输路径（中继或 P2P）完全无关。 |
| **命令执行模型** | AST 解析后直接 `exec`，不经过 shell | 策略校验的 argv 与内核执行的 argv 严格一致，消除 shell 解析差异导致的绕过。 |
| **特权隔离** | `elevator`（仅管 TUN/路由/DNS）+ 非特权主进程 | TUN 需要特权，而 `executor` 必须以登录用户身份运行以复用本地登录态并杜绝 root 远程执行。 |

---

## 4. 组件与角色设计

### 4.1 角色分类总览

| 层级 | 组件 / 角色 | 面向对象 | 授权与验证职责 |
| --- | --- | --- | --- |
| **控制面** | `agentserver` | 管理员、普通用户、`agentrelay`、`agentedge` | 唯一状态真值与策略预检/渲染中心；认证内部组件并执行 `system:relays` / `system:edges` 硬隔离 |
| **HTTP 边缘** | `agentedge` | 公网浏览器、经 Relay 转交的成员 HTTPS 请求 | 终结 `*.<ws>` TLS，向 `agentserver` 查询服务鉴权与 `target_relay`，单向拨号 Relay 交付 HTTP/1.1 |
| **节点接入与转发** | `agentrelay` | `agentd` 实例、`agentedge`、对端 `agentrelay` | 维持节点长连接、终结控制流、本地验签与按控制面答案转发（含跨 Relay 一跳） |
| **消费侧（`agentd`）** | `ingress`、`submitter` | 本机应用、浏览器、SSH 客户端、AI Agent | 发起 `tcp` / `task` 流并签名 `Open`；验证 `executor` 返回的任务输出签名 |
| **提供侧（`agentd`）** | `egress`、`service`、`executor` | Workspace 内其他节点及经 Edge 授权的访客 | 独立验签、核对成员证书与生效策略（自管时上报策略供控制面预检），执行最终操作 |

### 4.2 `agentserver`（无状态多副本控制面）

`agentserver` 以多副本无状态模式部署，所有状态统一保存在 PostgreSQL 中（单一幂等 [schema.sql](file:///Users/bytedance/projects/agentd/internal/store/schema.sql)，无 migration 历史表），包含七个核心模块：

- **Coordinator（目录与状态协调）**：维护 Workspace、全局用户、成员目录（公钥、名字、角色上限）、分组与组密钥、Workspace 密钥、成员证书签发/续期/吊销、服务注册表、一次性 Join Token 与审计日志。处理来自 `ReportNodeMessage` 的节点消息，并使用对应 Workspace 私钥签发 `Signed` 信封经 `Watch(Deliver)` 下发。
- **Policy Engine（策略渲染与预检）**：存储中央策略，为每个 `policy_source: server` 的提供侧角色渲染 `(public_key | "*", allow | deny, target)` 规则并推送 `PolicyUpdate`；在 `Lookup` 请求中同时承担转发预检（受管用渲染结果，自管用节点随 `Advertise` 上报的生效策略）与 HTTP 服务边缘鉴权。
- **Routing（路由与分流）**：评估 Workspace 路由表为 `Lookup` 选择出口节点；为各 `ingress` 节点渲染不含目的节点的分流表（开启 `reveal_to` 的 P2P 条目除外）。
- **Async Job Queue（多副本持久化异步任务系统，`internal/jobs`）**：基于 PostgreSQL `async_jobs` 表实现的无外部中间件任务队列，使用部分唯一索引 `async_jobs_active_dedupe_idx (kind, dedupe_key) WHERE status IN ('pending', 'running')` 做全局去重、`FOR UPDATE SKIP LOCKED` + `pg_notify` 实时无锁抢占、心跳 Lease 崩溃自动接管，以及封装的三阶段状态机（`PRE_CHECK → EXECUTE → POST_CHECK`）+ `checkpoint` JSONB 落盘。统一承接 `provider.verify.dns`、`provider.verify.issuer`、`cert.issue.workspace`、`cert.issue.relay`、`dns.upsert`、`dns.delete` 与周期性 `maintenance.gc` 任务，并通过 `/api/v1/admin/jobs` 与 Web 控制台暴露观测、重试与取消能力。
- **CertManager（自闭环 ACME 与内部证书）**：内置 Cloudflare 与 DNSPod API 3.0 的 ACME DNS-01 签发器与通用 `DNSMutator`（支持 `UpsertRecord` / `DeleteRecordsByName`），支持 Let's Encrypt 与 Google Trust Services（ECC 默认链 `?chain_attributes=ecc` + EAB）。Brand-New 启动时不预设任何外部 DNS Provider / Certificate Issuer / Domain；管理员在控制台按需配置并经异步校验进入 `ready` 后，所有证书签发/续期统一入队至 `Async Job Queue`；ACME 账户首次注册通过 PG Advisory Lock 跨副本串行化以保护一次性 EAB 密钥；每次创建的 `_acme-challenge` TXT 记录 ID 实时写入任务 `checkpoint`，崩溃接管时在 `PRE_CHECK` 阶段自动清理残留 TXT 记录。
- **Control Plane AuthN/Z & Lease（内部控制面服务）**：运行内置 `ML-DSA-65` 私有 CA，提供 `ControlService` gRPC 接口，负责 `Enroll` 签发与轮换短期证书/Bearer Token（Edge 凭集群 Bootstrap Token 自动扩缩；Relay 凭控制面为其签发的一次性绑定 `relay_token` 原子接入）、执行 `system:relays` / `system:edges` 最小权限拦截、维护 PostgreSQL 租约表（Relay/Edge 存活、Ready 状态与 `node_key → relay_name`）以及通过 `LISTEN/NOTIFY` 驱动跨副本 `Watch` 推送。
- **Web REST & Console**：在管理端口提供三条严格互斥的 HTTP 路由面：Instance Admin API（`/api/v1/admin/*`，含 `/jobs`）、Workspace User API（`/api/v1/workspaces` 与 `/api/v1/workspaces/*`，独立于 Admin 路由与 Handler）、Join Discovery API（`/api/v1/join/candidates`，仅凭一次性 `JoinTokenBearer` 只读校验不消费）、OIDC 登录流程（`/auth/*`，state 与加密 session 均持久化至 PostgreSQL 支持多副本）及由 OpenAPI 生成、严格基于官方 shadcn/ui 组件库构建并内嵌的 Web 控制台（Admin mode 仅展示实例级导航，Workspace mode 展示用户所属工作区导航）。

### 4.3 `agentrelay`（纯 Hub 数据面与节点接入）

`agentrelay` 是纯数据面中继与节点接入点，无持久化数据库，只持有内存缓存与自身单域名 TLS 证书：

- **Hub（节点会话管理）**：接受 `agentd` 的 `SESSION_NODE` 会话（PQ Session 响应方）。握手时调 `Lookup(node)` 或 `Lookup(join)`；同一公钥新会话自动替换旧会话；节点上下线实时通过 `RenewLease` 同步至 PostgreSQL，使全网即时感知节点位置。
- **Control（控制流终结）**：终结每个节点的 Stream 1。将节点发来的 `Advertise`、`PolicyApplied`、`Pull`、`RelayReport` 与 P2P 信令附带已认证节点公钥通过 `ReportNodeMessage` 转交控制面；将 `Watch` 收到的 `Deliver`（已带 Workspace 签名）原样写入对应节点的控制流。
- **Forwarder（流校验与拼接）**：
  - 对来自本地节点的非 HTTP 流：执行本地验签与防重放，调 `Lookup(stream)`（带 TTL 缓存）获取 `target` 与 `target_relay`；目标在本机则直接开流拼接，在远端则经 `SESSION_RELAY_PEER` 一跳转发。
  - 对来自本地节点的 HTTP 服务流：验证成员会话身份后，通过受信任通道转交任意健康 `agentedge` 的内部成员 HTTP 入口，附上已认证的成员公钥与名字（**绝不信任客户端自报的 HTTP 头**）。
  - 对来自 `agentedge`（`SESSION_EDGE`）或对端 Relay（`SESSION_RELAY_PEER`）的入站流：校验对端属于控制面下发的受信任名册，校验签名与时间窗，直接投递至本机在线的目标节点，**不再二次查询、不再二次转跳**。
- **Cache（答案缓存）**：按查询键与控制面返回的 TTL（默认 60 s）做有界 LRU 缓存；收到 `Watch(RelayInvalidate)` 立即清理对应 Workspace 条目并踢掉被吊销节点。控制面短暂不可达时，已缓存组合继续转发，未命中请求返回 `CONTROL_NOT_READY` 并退避。
- **Well-Known 与 STUN**：`GET /.well-known/agentd?workspace=<base>` 返回该 Workspace 对应的 `RelayCert`、协议版本区间与 transport 路径；可选开启 UDP `:3478` STUN 反射供 P2P 使用。

### 4.4 `agentedge`（无状态多副本 HTTP 服务边缘）

`agentedge` 专注于 HTTPS 终结与反向代理，可像普通无状态 Web 服务一样按 QPS 水平扩缩，置于网关 `TLSRoute`（如 `*.*.agent.<domain>`）或四层负载均衡之后：

- **TLS 终结（仅内存持有通配证书）**：通过 gRPC `Watch` 从 `agentserver` 订阅所服务 Workspace 的通配证书 `*.<ws>`（按需加载并自动热更新），绝不落盘。按 SNI 选择证书终结客户端 TLS（支持浏览器侧协商 HTTP/2，后端统一转 HTTP/1.1）。
- **双入口处理**：
  1. **公网 HTTPS 入口（`:443`，可选 `:80` 回 `301`）**：彻底剥离请求中外部伪造的 `X-Agentd-Peer` / `X-Agentd-Peer-Key` 头；向控制面调 `Lookup(http_service)` 核对策略（如是否允许 `public`/`*` 或边缘登录身份）并取得 `{target, target_relay}`；未授权返回统一说明页或 403。
  2. **内部成员 HTTP 入口（`:8444`，PQ TLS 1.3 `X25519MLKEM768` + `ML-DSA-65` SPIFFE mTLS）**：面向多副本 `agentedge` ClusterIP 负载均衡，通过控制面 CA 与 SPIFFE 角色组（`relay` ↔ `edge`）互相认证（彻底避免 per-Pod 静态密钥绑定问题）。接收来自 `agentrelay` 转交的成员 HTTPS/HTTP 流及其经密码学认证的成员公钥与名称；调用 `Lookup(http_service, peer_key)` 核对成员权限，通过后注入权威的 `X-Agentd-Peer: <name>` 与 `X-Agentd-Peer-Key: <pubkey>`。
- **单向内部会话（`SESSION_EDGE`）**：Edge 按需向 `target_relay` 拨号建立 `PQ Session + yamux` 单向会话，使用自身 `ML-DSA-65` 密钥签名 `StreamOpen(from=edge, to=service_node, proto=http)`，经 `httputil.ReverseProxy` 以 HTTP/1.1 反向代理（完整支持 WebSocket 升级、保留原始 `Host`、附加 `X-Forwarded-For/Proto/Host`）。
- **独立运维端口**：健康检查 `/healthz`、就绪检查 `/readyz` 与 `/metrics` 绑定在独立内部运维端口（默认 `:9090`），绝不与 `:443` 上任意用户服务路径冲突。
- **独立身份名册**：Edge 的公钥由控制面通过 `Welcome.edges` 单独下发给服务节点用于验签，**绝不混入 `Welcome.relays` 候选池**，防止 `agentd` 误将 Edge 当作可接入的 Relay。

### 4.5 Relay 注册准入流程、多 Relay 池与节点迁移恢复

`agentrelay` 与中心控制面（`agentserver` + `agentedge`）彻底解耦、**独立部署**（按地域/云商独立安装 `deploy/helm/agentrelay` 或单机部署），其注册接入严格遵循 **7 步控制面准入与 Ready 门禁状态机**（不再由 Relay 凭共享密钥盲目自报上线）：

```
1. Admin 创建 Relay       ── POST /api/v1/admin/relays {name, domain} ──► agentserver（无需手填 ML-DSA-65 公钥）
2. 校验 Domain Ready      ── 核对 domain 命中 status == ready 的 InstanceDomain（须已绑定 ready 的 DNSProvider 与 CertificateIssuer）
                              若未就绪直接返回 409 DOMAIN_NOT_READY
3. 落库 + 签发绑定 Token  ── 写入 relays (status = registering, public_key = NULL)
                              签发仅绑定该 relay_name 的一次性 join_token（明文仅返回一次，支持轮换）
                              同步入队 async_jobs (cert.issue.relay) 提前开始 ACME DNS-01 签发
4. 独立部署 agentrelay    ── 携带 control.grpc_addr + 一次性 join_token 启动，本机生成 ML-DSA-65 密钥对并调用 Enroll
5. 原子消费 Token 绑定    ── agentserver 事务内原子消费 relay_token、写入该 Relay 公钥、签发短期 SPIFFE mTLS 证书
                              并返回权威的 name / domain / url（状态进入 cert_pending）
6. 下发公网 TLS 证书      ── agentserver 经 gRPC Watch 推送 RelayTLSCertEvent（单域名 TLS 证书）与各 Workspace 的 RelayCert
7. 自检 Ready 并放量      ── agentrelay 加载有效证书并校验域名匹配后 /readyz 变 200，经 RenewLease(ready=true) 上报
                              agentserver 将其置为 active，此后才进入 /api/v1/join/candidates 与 Welcome.relays
```

- **Ready 门禁不变量**：未完成 `Enroll` 绑定公钥（`registering`）或未收到有效公网 TLS 证书（`cert_pending`）的 Relay **绝不进入** `/api/v1/join/candidates`、`Welcome.relays` 或对端 Relay 名册；本地开发/仿真测试使用内置 `selfsigned` Issuer 走完全相同的 7 步与 Watch 证书下发路径。
- **多 Relay 动态池**：同一个 `agentserver` 下所有 `status == active` 的 `agentrelay` 组成动态资源池，Workspace 默认可使用池中全部健康 Relay（亦可通过标签选择器限定子集）：

- **节点选主与切换**：每个 `agentd` 实例从 `Welcome.relays` 候选列表中按延迟探测与迟滞策略选择唯一主 Relay。主 Relay 连续失败或被管理员标记 `draining` 时，节点自动无缝切换至下一可用 Relay；节点侧永远只有一条控制/数据主会话。
- **跨 Relay 一跳转发（`SESSION_RELAY_PEER`）**：
  - 控制面通过 `Watch` 向所有 Relay 下发在线 Peer 名册（名称、公钥、URL、标签）。Relay 间按名册建立 `PQ Session + yamux` 双向复用会话（任一方向拨通即可，允许仅能出站的内网 Relay 加入池中）。
  - 当源 Relay 查得 `target_relay != self` 时，将原始 `StreamOpen` 与成员证书通过 `SESSION_RELAY_PEER` 投递至 `target_relay`（最多一跳，严禁环路或多跳转发）。
  - 目的节点的验签条件中，对中继流接受 `Open.to` 为 `Welcome.relays` 中任一合法 Relay 公钥。
- **节点迁移与非幂等请求保护**：
  - 当服务节点（如 `homepc`）从 `relay-2` 断开并重连至 `relay-1` 时，`relay-1` 立即通过 `RenewLease` 刷新 PostgreSQL 位置表，`agentserver` 随即向所有 Edge 与 Relay 广播 `RelayInvalidate`，并通知旧 Relay 关闭残留会话。
  - 若在失效送达前仍有流命中旧 `target_relay`，旧 Relay 立刻返回 `TARGET_OFFLINE`。发起侧（Edge 或源 Relay）丢弃该条缓存并重查一次 `Lookup`：
    - 在 TCP/流建立尚未发出请求体阶段，允许自动重连至新 `target_relay`。
    - **对已经开始发送请求体的 HTTP 请求，禁止盲目自动重放**（防止非幂等 `POST`/`PUT` 重复执行），直接返回 `502 Bad Gateway` 交由客户端决策。

### 4.6 `agentd` 消费侧角色：`ingress` 与 `submitter`

#### `ingress`

职责：捕获本机 TLS 与 SSH 连接，按分流表决定直连、拒绝或封装为 `tcp` 流交给主 Relay。四种入口共享同一 dispatcher：

- **HTTP 代理（CONNECT）**、**SOCKS5（CONNECT，不做 UDP ASSOCIATE）**、**`agentd connect <host> <port>`**（专供 SSH `ProxyCommand` 经本机 unix socket 调用，零 TUN 依赖）。
- **TUN 模式（跨平台 + `elevator` 特权拆分）**：
  - `elevator` 作为系统服务运行（macOS LaunchDaemon、Linux systemd system unit、Windows System Service），仅接受安装者 UID / SID（Unix peer cred / Windows ACL）的本地连接，同一时刻仅服务一个 `agentd` 实例，断开或退出时自动恢复原路由与系统 DNS。
  - **Linux**：创建 `agentd0`（`IFF_NO_PI`），经 `SCM_RIGHTS` 传递 fd；用 `0.0.0.0/1` 与 `128.0.0.0/1` 接管流量（或 `tun.capture: fakeip` 仅路由 Fake-IP 段）；`agentd` 自身出站绑定物理接口源地址配合策略路由（`lookup 5200`）防自环；DNS 适配 `systemd-resolved` 与 `resolv.conf`。
  - **macOS**：创建 `utun` 并传递 fd；自身出站使用 `IP_BOUND_IF` 绕过 TUN；DNS 经 `scutil` 写入主服务 `Setup:` 配置（避免 DHCP `State:` DNS 绑死物理口），换网与退出时自动恢复。
  - **Windows**：使用经 SHA-256 校验的 `wintun` 驱动；因会话句柄不可跨进程传递，由 `elevator` 持有适配器并在本机 socket 上以 `[type][u16 len][payload]` 帧转发 IP 包；自身出站使用 `IP_UNICAST_IF` 防自环，`netsh` 配置地址/路由/DNS，关闭即删。
  - **网络切换感知**：`elevator` 周期检测物理网络变化并推送给 `agentd`，`agentd` 自动重绑物理接口并重连 Relay。
  - **UDP 与 QUIC 处理**：UDP 53 交内置 DNS；UDP 443 解密 QUIC Initial（v1/v2）提取 SNI，命中转发或服务域名的丢弃以促使浏览器平滑回退 TCP/TLS；其余 UDP 全部经 netstack UDP forwarder 原样直通，不影响 NTP、VoIP 与其他 VPN。
  - **80 端口与决策日志**：到工作区服务域名 80 端口本地直接返回 `301 -> https://`；每条连接写入结构化决策日志（域名来源、协议、判定、`responder`、耗时与 ECH 统计）。

#### `submitter`

职责：向本机 AI Agent 与用户暴露远程任务下发能力，仅绑定本机回环/socket：

- 内置本机 HTTP MCP Server，`agentd mcp` 提供 stdio 桥接；同步提供 CLI `agentd task exec` / `agentd task stdin`。
- 固定工具 `agentd_list_executors()` 列出所有在线 executor；动态工具按 `<executor>__<tool>` 自动生成（如 `office__exec_command`、`office__write_stdin`）。
- 工具参数严格裁剪，屏蔽 Codex 中与沙箱审批或解释器选择相关的危险参数；工具描述限长并强制标注来源节点前缀，防范跨节点 Prompt Injection。
- 验证 `executor` 对 `function_call_output` 的 `ML-DSA-65` 签名；会话中断或验签失败一律返回明确的「结果未知」并附带 `call_id`，不静默自动重试，由调用方复用 `idempotency_key`（映射至协议 `call_id`）触发 `executor` 去重取回。

### 4.7 `agentd` 提供侧角色：`egress`、`service` 与 `executor`

#### `egress`

职责：代表 Workspace 成员发起 TLS 与 SSH 出站连接。

- 收到 `tcp` 流后依次执行：验签 → 核对 `to` 为受信任 Relay（或直连时为自身）→ 时间窗与 `(from, nonce)` 防重放 → 验证成员证书并匹配生效策略（显式 deny 优先，默认拒绝）→ 本机解析域名并拨号指定端口 → 回 `Ack`。
- **协议复核（防伪报域名/协议绕过）**：`tls` 重新解析首段 ClientHello，强制 SNI 与头部 `domain` 一致；`ssh` 在客户端首行到达时核验必须以 `SSH-` 开头（不阻塞服务端先发 banner），不符即立刻 `Reset()`。

#### `service`

职责：将本机明文 HTTP 服务或 SSH 服务暴露为 Workspace 真实域名。支持两种协议：

- **HTTP 服务（`proto: http`，默认）**：仅接受来自受信任 `agentedge`（`from ∈ Welcome.edges`、`to == self`）的 `tcp/http` 流，做本机 HTTP/1.1 反向代理至明文 `target`（固定保留原始 `Host`、附 `X-Forwarded-*`、透传 WebSocket 升级）。TLS 终结与访问授权由 `agentedge` 与 `agentserver` 完成。
- **SSH 服务（`proto: ssh`）**：仅接受成员经 `ingress` 发起的流（不经过 `agentedge`，也不开放公网 443）；服务节点独立验签、核对成员证书与策略后按字节透传至本机目标端口（如 `:22`）。

#### `executor`

职责：以当前登录用户身份，在白名单策略内执行 Codex tool call。

- 收到 `task` 流后依次执行：验签（覆盖 `Open` 与整个 `function_call`）→ 核对 `task.executor == self`、`to` 合法及防重放 → 按 `(from, call_id)` 去重（10 分钟缓存，重复请求直接返回缓存结果或附着进行中会话）→ 校验工具名 → AST 命令解析与策略判定 → 执行。
- **不经 Shell 执行**：使用 `mvdan.cc/sh/v3/syntax` 将 `cmd` 解析为简单命令序列，仅允许字面量词、`|`、`&&`、`||`、`;`；变量展开、命令替换、重定向、通配符、子 shell 等语法一律拒绝。由 Go 进程直接 `exec` 每个简单命令并在用户态衔接管道与短路逻辑。
- **程序路径锁定与前缀匹配**：可执行程序即 `allow` 规则中出现过的 `argv[0]`（启动时按本地 PATH 解析锁定或直接写绝对路径），实际执行路径永远取自规则而非调用方输入；按 `argv` 前缀数组匹配，管道或复合命令中任一子命令未获放行即整体拒绝。
- **显式高危开关**：`write_stdin` 仅在命中规则显式声明 `stdin: true` 时启用（否则直接关闭进程 stdin）；完整 shell 仅在命中规则显式声明 `shell: true` 时启用并给出明确安全警告。
- **资源限制、审计与输出签名**：限定 `workdir` 目录边界、仅透传环境变量白名单、限制最大会话数/超时/输出字节（1 MiB）；所有执行追加写入 `audit.log`；最终 `function_call_output` 由 `executor` 私钥签名返回。

---

## 5. 域名、证书、路由与策略

### 5.1 域名体系、Domain Ready 状态机与公网解析

| 对象 | 域名形态 | 示例 | 路由承载 |
| --- | --- | --- | --- |
| `agentserver` 管理与控制口 | 独立域名 | `admin.agentsrv.example.com` / `ctrl.agentsrv.example.com` | Gateway `HTTPRoute` / `TLSRoute` 或内网直连 |
| `agentrelay`（独立部署实例） | 精确子域名 | `relay-1.agentsrv.example.com`、`relay-2.agentsrv.example.com` | 各自基础设施的 Gateway `TLSRoute` / LB 精确匹配（**不使用通配**） |
| Workspace 基础域名 | `<ws>.<instance_domain>`（由所选 `domain_id` 生成） | `home.agentsrv.example.com` | — |
| Workspace 服务域名 | `<service>.<base_domain>` | `nas.home.agentsrv.example.com`（HTTP `:443`）、`homepc.home.agentsrv.example.com`（SSH `:22`） | HTTP 服务由 Gateway `TLSRoute` 通配转发至 `agentedge` 池 |

**Brand-New 引导与三层依赖就绪状态机（`DNSProvider` + `CertificateIssuer` → `InstanceDomain`）**：

Brand-New 启动后，控制面**不预设任何外部 DNS Provider、Certificate Issuer 或业务 Domain**，管理员须在 Web Console 按依赖顺序配置并由 PostgreSQL 异步任务驱动验证收敛：

1. **`DNSProvider` 状态机（`pending → verifying → ready | failed | disabled`）**：创建/更新时入队 `provider.verify.dns`，使用加密存储的凭据调用云商 API 校验每个声明的 `zone` 均在该账号下真实存在且可访问，全部通过置 `ready`，否则置 `failed` 并记录 `last_error`。
2. **`CertificateIssuer` 状态机（`pending → verifying → ready | failed | disabled`）**：创建/更新时入队 `provider.verify.issuer`，在 PG Advisory Lock 保护下探测 ACME Directory 并完成（或复用）ACME 账号注册（立即校验 EAB 一次性密钥有效性），成功后置 `ready` 且 `account_status = ready`，否则置 `failed`。
3. **`InstanceDomain` 状态机（`pending → ready | failed | disabled`）**：严格满足组合不变量：
   $$\text{Domain.status} = \text{ready} \iff (\text{dns\_provider\_id} \neq \varnothing \land \text{DNSProvider.status} = \text{ready} \land \text{zone 覆盖当前 domain}) \land (\text{certificate\_issuer\_id} \neq \varnothing \land \text{CertificateIssuer.status} = \text{ready})$$
   - 当所绑定的 `DNSProvider` 或 `CertificateIssuer` 尚未验证、验证失败或被禁用时，`InstanceDomain` 保持 `pending` 或降级为 `failed`，并展示缺失的依赖项原因；
   - **硬准入门禁**：创建 **Relay**（校验目标 `relay.domain` 命中 `ready` 的 `InstanceDomain`）与创建 **Workspace**（校验所选 `domain_id` 处于 `ready`）前必须通过 Domain Ready 检查，未就绪直接拒绝（`409 DOMAIN_NOT_READY`）。

公网 DNS 解析属于 **Instance 级策略**（配置在各 DNS Provider 上，而非 Workspace 上）：

- 仅成员内部访问时，可不发布任何服务公网记录（成员经 `ingress` Fake-IP 或代理请求寻址）。
- 当需要对外开放策略包含 `public` (`*`) 的 HTTP 服务时，可在对应 `dns_provider` 上开启公网 DNS 记录管理，由 `agentserver` 自动维护 `*.<base_domain>` CNAME 指向 `agentedge` 入口域名（若前有 Cloudflare，多级通配记录使用灰云直指入口）。

### 5.2 自闭环 ACME DNS-01 证书管理

`agentserver` 内置完整 ACME 客户端（基于 `golang.org/x/crypto/acme`），**彻底解耦 `cert-manager` 等外部基础设施**：

- **DNS 提供方（`DNSClient` / `DNSMutator` 接口）**：原生支持 **Cloudflare** 与 **DNSPod（腾讯云 API 3.0 官方 Go SDK，默认线路、TTL ≥ 600）**，同时支持 ACME DNS-01 临时 TXT 增删与通用记录幂等更新/删除（`UpsertRecord`、`DeleteRecordsByName`）。凭据在 PostgreSQL 中通过 `Store.Seal`（AES-256-GCM）加密落盘，写入 API 为 write-only、读取永不回显。签发与变更时按目标域名在所有 `dns_providers[].zones` 中取最长后缀匹配选择提供方。
- **证书签发方（`CertificateIssuer`）与跨副本防重**：原生支持 **Let's Encrypt** 与 **Google Trust Services（GTS，默认 `?chain_attributes=ecc` 链，支持 EAB 外部账号绑定）**。针对 GTS 单次生效的 EAB 密钥特性，账户注册由 **PostgreSQL Advisory Lock 跨副本串行化**：先以加密保存的 ACME 账户私钥探测已有账号（`onlyReturnExisting`），不存在时才携带 EAB 注册，确保多副本并发启动不会撞废一次性 EAB Key。
- **三阶段持久化异步执行**：全部证书签发/续期与 DNS 记录变更均通过 `async_jobs` 队列执行（`PRE_CHECK → EXECUTE → POST_CHECK`），按 `(kind, dedupe_key)` 全局去重；DNS-01 每次创建的 TXT 记录 ID 即时记入任务 `checkpoint`，崩溃接管或重试时在 `PRE_CHECK` 自动清理残留记录，`POST_CHECK` 校验落库 PEM 与叶证书完整性后才标为 `succeeded`。
- **按组件最小权限隔离分发**：
  1. **Workspace 通配证书 `*.<ws>`**：创建 Workspace 或变更域名时自动申请（期间 HTTP 服务状态为 `cert_pending`），到期前 30 天自动续期；经 gRPC `Watch` **仅下发至 `agentedge` 内存**，严禁下发给任何 `agentrelay`。
  2. **Relay 单域名公网 TLS 证书 `relay-N.<domain>`**：自动申请并提前 30 天续期；经 gRPC `Watch` **仅下发至对应的单个 `agentrelay`**。
  3. **内部工作区证书（`RelayCert`、`MembershipCert`）**：由 `agentserver` 定期巡检，在有效期过半时自动重签并经 `Watch` 推送。

### 5.3 协议与域名识别顺序

进入 `ingress` 的每条 TCP 连接严格按以下四步顺序识别：

1. **目的地命中 Fake-IP 池**：由映射反查域名 `D`（必为工作区服务域名或分流表 `via` 域名）。在 200 ms / 16 KiB 预算内读取首段数据：若为 TLS ClientHello 则要求 SNI 严格等于 `D`（`proto: tls`）；若首行以 `SSH-` 开头或目的端口为 22 则直接判为 `proto: ssh`（不等待客户端首字节）；若为 80 端口 HTTP 请求则返回 `301 -> https://`；其余一律 `RST`，绝不拨向虚拟地址。
2. **端口位于 `sniffing.skip_ports`**（默认 `22, 25, 110, 143, 3306`）：跳过嗅探直接直连，避免服务端先说话协议空等超时，以及避免对无域名信息的纯 IP SSH 徒劳嗅探。
3. **TLS ClientHello 嗅探**：在 200 ms / 16 KiB 预算内按 TLS record 长度头累积完整首条 record（兼容 Chrome 后量子 ML-KEM 跨多 TCP 段的 1.8 KB+ ClientHello），提取 SNI 并查分流表与服务表：`via` 或服务域名开流交 Relay，`direct` 直连并回放已读字节，`reject` 本地 RST；若含 ECH 扩展则记录状态计数。
4. **兜底**：无 SNI 的 TLS 或非 TLS 连接，直连原始目标 IP 与端口并回放已读字节。

代理模式（HTTP CONNECT / SOCKS5 / `agentd connect`）自带目标域名，嗅探仅用于确认协议；若 TLS SNI 与代理请求域名不一致，以 SNI 为准并记日志。

### 5.4 内置 Fake-IP DNS 与 DoH / ECH 对策

仅在 TUN 模式下启用内置 DNS（监听 UDP 53 与 TCP 53，防止 TC 截断重试绕过）：

- **返回 Fake-IP 的两类域名**：① 工作区服务域名（确保成员访问走带身份路径）；② 分流表判定为 `via` 的域名（使校外无法解析的内网域名及无 SNI 的 SSH 正常建连）。其余域名一律经物理接口转发上游解析器返回真实 IP。
- **地址池与确定性分配**：IPv4 使用 `198.18.0.0/15`（RFC 2544），IPv6 使用 `2001:2::/48`（RFC 5180，避开家庭 ULA 冲突）。按域名确定性哈希分配，跨重启保持稳定以兼容浏览器 OS 级 60 秒 DNS 缓存。
- **对抗 DoH 与 ECH 静默绕过**：
  - 剥离所有上游 DNS 应答中的 `HTTPS`（Type 65）与 `SVCB` 记录，阻止浏览器静默获取 ECH 配置。
  - 对 Firefox 金丝雀域名 `use-application-dns.net` 返回 `NXDOMAIN`。
  - 在 TUN 模式下对已知公共 DoH 端点 SNI（如 `dns.google`、`cloudflare-dns.com`、`mozilla.cloudflare-dns.com`，可配置）本地 RST，促使其回退常规 DNS。
  - 在 `agentd status` 中持续统计带 ECH 扩展或公共外层 SNI 的连接，便于排查显式配置的浏览器 DoH。

### 5.5 路由表与分流表

路由表按 Workspace 维护在 `agentserver`，每条规则形如 `(from, proto, domains, to[, reveal_to])`：

```yaml
routes:
  - { from: group:pc,  proto: [tls, ssh], domains: [{ kind: suffix, value: ucas.edu.cn }, { kind: suffix, value: ucas.ac.cn }], to: dorm }
  - { from: workspace, proto: [tls],      domains: [{ kind: domain, value: login.ucas.edu.cn }], to: direct }
  - { from: workspace, proto: [tls, ssh], domains: [{ kind: suffix, value: internal.example.com }], to: office }
default: direct
```

- **匹配规则**：先筛选 `from` 包含发起节点且 `proto` 匹配的条目，再按域名具体程度取最具体者（`domain` 精确 > 更长 `suffix` > 更短 `suffix` > `default`）；同等具体时按顺序取前者。服务域名由服务注册自动路由，无需写路由表。
- **分流表投影**：`agentserver` 为每个 `ingress` 渲染去除了具体 `to` 节点的分流表（仅保留 `via` / `direct` / `reject` 与版本号；仅当路由项显式开启 P2P `reveal_to: true` 时附带目的节点公钥）。
- **失败回退**：`Ack` 返回目标离线、无路由或控制面不可达时，`ingress` 默认按 `fallback: direct` 回退直连并回放已缓存的首段数据（目标为服务域名、目的地为 Fake-IP 或规则为 `reject` 时绝不回退）。

### 5.6 策略模型与策略来源

不论来自本地文件还是 `agentserver` 下发，提供侧节点执行的策略形态严格统一：

```
(public_key: <ML-DSA-65 公钥 | "*">, action: allow | deny, target)
```

| 角色 | 字面 `target` 形态（节点侧无目标组） | 执行点 |
| --- | --- | --- |
| `egress` | 单一 `proto`（`tls` 或 `ssh`）+ `domains` 列表（`{kind, value}`）+ 可选 `ports`（默认 tls 443 / ssh 22） | `egress` 节点（控制面同源预检） |
| `executor` | `argv` 前缀数组 + 可选 `stdin: bool` / `shell: bool` | `executor` 节点（控制面做主体级预检） |
| `service (ssh)` | `service` 名称 | `service` 节点（控制面同源预检） |
| `service (http)` | `service` 名称（`public_key: "*"` 包含公网匿名访客） | 控制面判定、`agentedge` 执行 |

**无序判定规则**：显式 `deny` 优先于一切 `allow`；无 `deny` 命中时，任一 `allow` 命中即放行；否则默认拒绝。规则间无顺序依赖，便于合并中央渲染规则与本地刹车规则。

**按角色的策略来源（`policy_source`）**：

| `policy_source` | 节点实际生效规则 | 下发处理 | 控制面预检依据 |
| --- | --- | --- | --- |
| `local`（默认） | 本地配置文件的 `policies` | 忽略下发并回 `PolicyApplied{applied: false}` | 节点随 `Advertise` 上报的生效策略 |
| `server` | 控制面渲染下发的规则；**忽略本地 `allow`，保留本地 `deny` 作为最终刹车** | 原子替换并回 `PolicyApplied{applied: true, version}` | 控制面自己渲染的策略 |

### 5.7 身份层级、成员证书与中央策略渲染

**数据面身份层级（全链路 `ML-DSA-65`，FIPS 204）**：

| 层级 | 私钥持有者 | 核心用途 |
| --- | --- | --- |
| **节点密钥** | 各 `agentd` 实例（`node.key`，32 B seed） | 双向 PQ 会话认证；签 `Open`、任务与输出 |
| **组密钥** | `agentserver`（PG 密封） | 为组成员签发 `MembershipCert` |
| **Workspace 密钥** | `agentserver`（PG 密封） | 成员唯一钉住的信任根：签发 Workspace `MembershipCert`、所有发往节点的控制消息 `Signed` 信封、以及该 Workspace 的 `RelayCert` |
| **Relay 密钥** | 各 `agentrelay` 实例 | PQ 会话双向认证（承接节点/Edge/Peer 会话） |
| **Edge 密钥** | 各 `agentedge` 实例 | PQ 会话发起 `SESSION_EDGE`、签名发往服务节点的 `StreamOpen(proto=http)` |

**成员证书机制**：

- 证书内容：`{member_pubkey, issuer_pubkey, workspace, role_caps, issued_at, expires_at, group_name}`，由组或 Workspace 私钥以 `ML-DSA-65` 域分离上下文签名。
- 默认有效期 1 小时，剩余寿命过半时自动经 `Update` 续发；成员离组或被吊销时立即停发并向 Workspace 全员广播吊销记录（保留至过期时刻）。
- 发起方开流时将所持证书附于 `StreamOpen.certs`（最多 16 份）。接收方仅校验签发者出现在自身规则中的证书，验证通过即把 `issuer_pubkey` 并入发起方身份集合。成员进出组**无需重渲染或推送任何节点的策略**。

**中央策略渲染算法**：

控制面策略支持五类主体：`node:<name>`、`group:<name>`、`workspace`、`public` 以及面向未来边缘登录的 `user:` / `usergroup:`。渲染到 `policy_source: server` 的提供侧节点时，将 `node:` 替换为节点公钥、`group:` 替换为组公钥、`workspace` 替换为 Workspace 公钥、`public` 替换为 `*`（丢弃人类主体），按角色分组计算哈希，仅在变化时递增版本号并推送 `PolicyUpdate`。HTTP 服务边缘策略保留全部主体供 `agentedge` 判定。

---

## 6. 接口与协议规范

### 6.1 对外接口全景总览

#### 1. `agentserver` 暴露的接口

| 接口面 | 协议与默认端口 | 面向调用方 | 认证方式 | 核心端点 / RPC |
| --- | --- | --- | --- | --- |
| **Instance Admin API** | HTTPS REST (`:7800` / `HTTPRoute`) | 平台超级管理员、Web Admin Console | `instance_admin` OIDC Bearer 或 Bootstrap `AdminToken` | `/api/v1/admin/*`（`domains`、`dns-providers`、`certificate-issuers`、`auth-providers`、`users`、`workspaces`、`nodes`、`groups`、`routes`、`policies`、`services`、`certificates`、`relays`、`edges`、`jobs`、`audit`） |
| **User Workspace API** | HTTPS REST (`:7800` / `HTTPRoute`) | 普通 Workspace 用户、Web User Console | OIDC Bearer（按 `owner`/`maintainer`/`member` RBAC，越权与不存在统一 404） | `/api/v1/workspaces/*`（仅返回自身有 membership 的 Workspace 及下属资源与审计） |
| **Join Discovery API** | HTTPS REST (`:7800` / `HTTPRoute`) | `agentd join`（唯一直接调 `agentserver` 的节点请求） | `JoinTokenBearer`（只读、不消费令牌） | `GET /api/v1/join/candidates` |
| **OIDC & Web Console** | HTTPS (`:7800` / `HTTPRoute`) | 浏览器 | OIDC Authorization Code Flow | `/auth/*`、静态 SPA、`/healthz` |
| **Internal `ControlService`** | **gRPC (HTTP/2 + Protobuf)** | 仅 `agentrelay` 与 `agentedge` | TLS 1.3 `X25519MLKEM768` + `ML-DSA-65`（mTLS 或短期 Bearer）+ RBAC 硬隔离 | `Enroll`、`Lookup`、`ReportNodeMessage`、`RenewLease`、`Watch` |

#### 2. `agentrelay` 暴露的接口

| 端点 | 协议与端口 | 面向调用方 | 用途 |
| --- | --- | --- | --- |
| `GET /.well-known/agentd?workspace=<base>` | HTTPS `:443` | `agentd` | 返回 Workspace 签名的 `RelayCert`、支持协议版本与 transport 路径 |
| `GET /healthz`、`GET /readyz` | HTTPS `:443` / 内网运维探针 | K8s / LB | `/healthz` 检查进程存活；`/readyz` 在完成 `Enroll` 且加载控制面下发的有效单域名 TLS 证书后方返回 `200 OK` |
| `/ws`、`/up`、`/x/` | HTTPS `:443`（`PQ Session + yamux`） | `agentd` (`SESSION_NODE`)、`agentedge` (`SESSION_EDGE`)、其他 `agentrelay` (`SESSION_RELAY_PEER`) | 唯一数据面与节点控制流承载端点 |
| STUN Binding | UDP `:3478`（可选） | 开启 P2P 的 `agentd` | 公网反射地址探测 |

#### 3. `agentedge` 暴露的接口

| 端点 | 协议与端口 | 面向调用方 | 用途 |
| --- | --- | --- | --- |
| `https://<svc>.<ws>/*` | HTTPS `:443`（可选 `:80 -> 301`） | 公网浏览器 / HTTP 客户端 | SNI 终结 `*.<ws>` TLS，公网鉴权并经 `SESSION_EDGE` 反向代理至目标 Relay |
| 内部成员 HTTP 接入端点 | `:8444`（PQ TLS 1.3 `X25519MLKEM768` + `ML-DSA-65` SPIFFE mTLS） | 仅受信任 `agentrelay` | 接收成员经 `agentd` 访问的 HTTP 服务流与已认证成员身份，支持多副本 ClusterIP 负载均衡，注入 `X-Agentd-Peer*` 后反代交付 |
| `/healthz`、`/readyz`、`/metrics` | 内部运维端口（如 `:9090`） | K8s / Prometheus | 独立运维探针与指标，与用户服务路由完全隔离 |

### 6.2 `ControlService` gRPC 与多副本一致性

```protobuf
service ControlService {
  // 对齐 K8s kubelet Bootstrap：首次凭 Bootstrap Token 提交 ML-DSA-65 CSR 换取短期身份证书或 Bearer；
  // 到期前凭当前有效凭证调用同一接口无缝轮换续签。
  rpc Enroll(EnrollRequest) returns (EnrollResponse);

  // 无状态查询与上报：任意 agentserver 副本均可直接处理
  rpc Lookup(RelayLookup) returns (RelayAnswer);           // 节点查验 / 原子 join / 选路与策略预检 / 证书查询
  rpc ReportNodeMessage(NodeMessage) returns (Ack);        // 转交 Advertise / PolicyApplied / Pull / RelayReport / P2P 信令
  rpc RenewLease(LeaseRequest) returns (LeaseResponse);    // 定期续租：同步 Relay/Edge 存活与本机在线节点表

  // 声明式服务端流：基于递增版本号支持跨副本重连与增量追平
  rpc Watch(WatchRequest) returns (stream WatchEvent);     // 推送 RelayInvalidate / Deliver / WorkspaceCerts / RelayCert / 单域名 TLS / 名册
}
```

**无状态多副本一致性**：

- **租约（`Lease`）**：Relay/Edge 存活状态以及 `node_key → relay_name` 在线映射持久化于 PostgreSQL 租约表，组件定期调用 `RenewLease` 续租，超期未续自动视为离线；节点秒级掉线仍由目标 Relay 返回 `TARGET_OFFLINE` 实时纠错。
- **事件广播（`Watch` + PostgreSQL `LISTEN/NOTIFY`）**：任何状态变更（路由、策略、成员、位置、证书、名册）在 PostgreSQL 事务中原子推进单调递增版本号并触发 `NOTIFY`。任一 `agentserver` 副本均可承接 `Watch(since_version)`；组件断线或负载均衡切至其他副本时携带上次收到的 `since_version` 重连即可无缝补齐增量，无需引入 etcd 或 Redis。

- **持久化异步任务队列（`async_jobs` + `SKIP LOCKED` + `LISTEN/NOTIFY`）**：ACME 证书签发/续期、DNS 记录增删改与周期 GC 统一经 PostgreSQL `async_jobs` 队列表驱动：部分唯一索引保证跨副本同资源在途任务唯一；Worker 通过 `FOR UPDATE SKIP LOCKED` 无冲突抢占并定期心跳续租；任意副本崩溃后租约过期由其他副本自动接管并回到 `PRE_CHECK` 清理 `checkpoint` 中记录的外部资源，彻底消除多副本后台任务并发竞态。

### 6.3 数据面分层与 Transport

```
┌───────────────────────────────────────────────────────────────────────────────┐
│ 签名层：节点用 ML-DSA-65 签 Open / 任务请求；executor 签输出；Workspace 签 Signed │
├───────────────────────────────────────────────────────────────────────────────┤
│ 多路复用流层：yamux（Stream 1 = control，其余 = tcp(tls/ssh/http) / task）       │
├───────────────────────────────────────────────────────────────────────────────┤
│ 后量子加密会话层：Hybrid X25519 + ML-KEM-768 + 双向 ML-DSA-65 + ChaCha20-Poly1305 │
├───────────────────────────────────────────────────────────────────────────────┤
│ Transport 层：ws（默认）/ xhttp（packet-up 回退）/ httpupgrade / p2p（QUIC）     │
└───────────────────────────────────────────────────────────────────────────────┘
```

四种 Transport 对上层只暴露唯一抽象——**一条可靠有序的双向字节流 `Conn`**，认证与多路复用全部在会话层统一完成：

| Transport | 形态与定位 | CDN 兼容性与约束 |
| --- | --- | --- |
| **`ws`（默认）** | WebSocket 二进制流，上下行对称、延迟最低 | 兼容 Cloudflare 全套餐；需 30 s 保活（规避 ~100 s 空闲断连），关闭 Bot Fight Mode / 缓存 / 压缩 |
| **`xhttp`** | 下行长 GET + 上行分片 POST（`packet-up` 带序号重排） | 兼容 CDN；作为 WebSocket 被封锁时的回退；响应头需带 `X-Accel-Buffering: no`、`Cache-Control: no-store`、`Content-Type: text/event-stream` |
| **`httpupgrade`** | WebSocket 样式 Upgrade 头后直接传输裸字节，无帧开销 | 需服务端保留 `bufio` 预读缓冲字节；按部署 CDN 实测启用 |
| **`p2p`（扩展）** | 节点间 UDP 打洞后的 QUIC 单双向流 | 不经 CDN；仅承载直连数据流（见 6.8） |

### 6.4 数据面会话、密钥派生、帧与控制消息

- **全链路 `ML-DSA-65` 静态身份 + 临时混合后量子密钥交换**：节点、Relay、Edge 各自仅维护一对 `ML-DSA-65`（FIPS 204）静态密钥（32 字节 seed、1952 字节公钥、3309 字节签名，**全链路零 Ed25519、零 `flynn/noise`**）。每次建连均在会话层现场生成临时 `X25519` 密钥对与 `ML-KEM-768`（FIPS 203）封装密钥，结合双方对握手 Transcript 的 `ML-DSA-65` 双向签名完成认证，再经 `HKDF-SHA256` 派生双向 `ChaCha20-Poly1305` 传输密钥，同时具备前向保密与抗量子窃听能力。
- **握手防重放**：握手消息 1 携带会话种类（`NODE` / `EDGE` / `RELAY_PEER` / `DIRECT`）、协议版本区间、TAI64N 单调递增时间戳与身份公钥（首次接入附 Join Token）。未在 5 秒内完成握手的连接立即断开限速。
- **加密帧与 Rekey**：每帧为 `[u16 len][AEAD ciphertext]`，按 16 KiB 切分；发送/接收每满 `2^20` 帧双方同步通过 `HKDF-SHA256` 派生新密钥轮换（Rekey），会话最长每 24 小时重建。
- **yamux 参数**：采用 libp2p `go-yamux v5`，初始流窗口 256 KiB 并按 RTT 自动扩展至最大 16 MiB；`ConnectionWriteTimeout` 调为 30 s；30 s yamux ping 保活；所有写错误路径统一以 `Reset()` 终止。
- **节点控制流消息（Stream 1，Protobuf）**：
  - 下行（封装在 Workspace 密钥签名的 `Signed` 信封内，上下文 `agentd/control/v1`，含收件节点、时间窗与版本号）：`Welcome`、`Update`、`PolicyUpdate`、`AdvertiseResult`、`Notice`、`P2PInvite`、`P2PResult`。
  - 上行（由 Relay 附会话公钥经 `ReportNodeMessage` 转交）：`Advertise`、`PolicyApplied`、`Pull`、`RelayReport`、`P2PConnect`、`P2PCandidates`、`P2PResult`。

### 6.5 流的打开、签名与头部

数据流首帧为 `StreamOpen{ open: SignedOpen{body, sig}, certs[] }`，其中 `sig` 为发起方用 `ML-DSA-65` 域分离上下文（`agentd/open/v1`）对原始 `body` 字节的签名（先验签后反序列化，无需规范化编码）。

`OpenBody` 核心字段：

| 字段 | 说明 |
| --- | --- |
| `kind` | `tcp` 或 `task` |
| `workspace` | Workspace 基础域名，阻断跨 Workspace 混用 |
| `from` | 发起方公钥（必须与 PQ 会话认证身份一致） |
| `to` | 下一跳公钥（节点发往主 Relay 时为该 Relay；Edge 发往服务节点时为服务节点；P2P 直连时为对端节点） |
| `issued_at`、`nonce` | 秒级签发时间（5 分钟窗口）与 16 字节随机数，接收方在窗口内按 `(from, nonce)` 去重 |
| `tcp` | `proto`（`tls` / `ssh` / `http`）、`domain`、`port` |
| `task` | 目标 `executor` 公钥与完整 Codex `function_call`（`call_id`、`name`、`arguments`） |

各类数据流及校验点：

| 流类型 | 路径 | 关键绑定校验 |
| --- | --- | --- |
| `tcp (tls / ssh)` | `ingress → 主 Relay [→ target_relay] → egress / service(ssh)` | `to ∈ 合法 Relay`，目标节点验 `from`、成员证书与策略；`egress` 复核 SNI / `SSH-` |
| `tcp (tls → http)` | `ingress → 主 Relay → agentedge → target_relay → service(http)` | Relay 仅传递经 PQ 会话认证的成员身份给 Edge；Edge 签名 `StreamOpen(from=edge, to=service_node, proto=http)`，`service` 校验 `from ∈ Welcome.edges && to == self` |
| `task` | `submitter → 主 Relay [→ target_relay] → executor` | `executor` 验 `task.executor == self` 与完整 `function_call` 签名，并对输出 `function_call_output` 签名返回 |

首段数据流水线：发起方发出 `StreamOpen` 后无需等待 `Ack` 即可紧跟发送首段应用数据；接收方在策略通过前将其限制在 16 KiB 有界缓冲中，拒绝即丢弃。

### 6.6 任务协议（Codex Tool Call & MCP 2025-06-18 规范）

请求与响应直接对齐 Codex Responses API 形态（`FunctionCall` / `FunctionCallOutput`），并在 `submitter` MCP Server 与 `executor` 侧完整遵循 **MCP 2025-06-18 官方协议规范**：

```json
{
  "type": "function_call",
  "call_id": "c_01",
  "name": "exec_command",
  "arguments": "{\"cmd\":\"lark-cli msg send --to ops --text hi\",\"workdir\":\"/Users/me/work\",\"yield_time_ms\":10000}"
}
```

```json
{
  "type": "function_call_output",
  "call_id": "c_01",
  "output": "Wall time: 0.8000 seconds\nProcess exited with code 0\nOutput:\nsent\n"
}
```

线上响应消息同时携带结构化字段（`output`、`wall_time_seconds`、`exit_code`、`session_id`、`chunk_id`、`original_token_count`），由 `submitter` 渲染为标准 Codex 文本并填入 MCP `structuredContent`（配套声明 `OutputSchema`）。

内置四个 `executor` 工具与一个本地发现工具，均携带标准 MCP `ToolAnnotations`（`readOnlyHint`、`destructiveHint`、`idempotentHint`、`openWorldHint`，由控制面策略或本地规则推导并随 `Advertise` 同步给 `submitter`）：

| 工具名 | 关键参数与语义 | 明确拒绝参数 / 安全约束 |
| --- | --- | --- |
| **`exec_command`** | `cmd`（必填）、`workdir`、`tty`（默认 `false`）、`yield_time_ms`（默认 10000，范围 250–30000）、`max_output_tokens`（默认 10000）、`idempotency_key`（MCP 侧映射为协议 `call_id` 触发 `(from, call_id)` 去重） | `shell`、`login`、`environment_id`、`justification`、`sandbox_permissions`、`additional_permissions`、`prefix_rule` |
| **`write_stdin`** | `session_id`（必填整数）、`chars`（空串为轮询）、`yield_time_ms`（写入默认 250 上限 30000；轮询默认 5000 上限 300000）、`max_output_tokens` | 仅当命中规则显式开启 `stdin: true` 时允许 |
| **`list_sessions`** | 只读列出该 `executor` 上属于当前调用方的活跃会话列表（`readOnlyHint: true`） | 严格按调用方公钥隔离，仅见自有会话 |
| **`cancel_session`** | 按 `session_id` 主动终止卡死或超时的运行中会话（`SIGTERM → SIGKILL`） | 仅可取消当前调用方发起的会话 |
| **`agentd_list_executors`**（MCP 固定内置） | 无参查询当前 Workspace 所有在线 `executor` 及其工具清单与 `ToolAnnotations` | 只读（`readOnlyHint: true`） |

协议不硬编码工具名集合，未来可直接扩展 `apply_patch` 或远端 MCP 工具。

### 6.7 流拼接工程规范

参考 Xray-core 与 go-yamux 生产实践，数据面流拼接必须遵守以下工程约束：

- **跨段嗅探累积**：按 TLS record 头声明长度累积至 `5 + len` 字节（受 200 ms 与 16 KiB 双上限约束，不限读次数），统一使用带 deadline 的读操作且超时绝不丢弃已读字节。
- **真正双向半关闭**：将 yamux 流 `Close()`（FIN）精确映射为底层 `TCPConn.CloseWrite()`，支持等待对端 EOF 后才输出响应的协议；异常或策略失败统一调用 `Reset()` 立即丢弃缓冲。
- **分协议空闲超时**：`tls` 流空闲超时 300 s；`ssh` 流不设应用层空闲超时（交互 shell 长静默依赖 yamux 30 s ping 与出站 TCP keepalive + `TCP_NODELAY`）。
- **单写者合帧**：会话层采用单一写 goroutine，将同时就绪的多个 Noise 帧合并写入单条 WebSocket 二进制消息，避免并发写竞态与小包放大；用户态对拷块大小设为 64 KiB。
- **XHTTP 亲和性**：启用 XHTTP `packet-up` 回退时，前向负载均衡需按路径 `sessionId` 保持亲和，确保下行 GET 与上行分片 POST 命中同一 Relay 实例。

### 6.8 P2P 直连扩展方案

P2P 是可选的第四种 Transport（`p2p.enabled: false` 默认关闭，两端均开启且控制面校验存在允许关系才触发），中继路径始终作为默认与兜底路径：

- **协议栈复用**：信令、STUN 候选地址收集、探测与 QUIC（ALPN `agentd-p2p/1`，临时自签 TLS 不承担认证）全部封装在 `p2p` transport 内部，对上仍只交出一条字节流 `Conn`；其上完全复用后量子加密会话层（`session_kind = DIRECT`）与 `yamux`（25 s 保活、5 分钟无流自动回收、开新流前 10 s 静默探活 ping）。HTTP 服务始终经 `agentedge`，不走 P2P。
- **单一 UDP 套接字与探测**：每个开启 P2P 的实例仅开一个 UDP 套接字（TUN 模式下绑定物理口）复用 STUN 查询、探测与 QUIC（`quic-go` 将首字节高两位为 0 的 STUN 报文交还上层）。探测报文采用 RFC 8489 STUN Binding + `USERNAME(invite_id)` + `MESSAGE-INTEGRITY-SHA256(punch_key)`，既防扫描放大又可在探测中学习对称 NAT 的 `prflx` 地址。
- **按次交换信令**：`agentserver` 作为会合点校验双方在线、均开启 P2P 且至少单向策略有 `allow`（限速每对节点 10 s 一次），通过 `P2PConnect → P2PInvite → P2PCandidates → P2PInvite` 按次交换候选地址，**不落盘、不常驻保存候选地址**。
- **流放置与 `reveal_to`**：任务（`task.executor`）与 SSH 服务（服务表）天然知晓目的节点；Egress 路由默认不暴露出口，仅当路由项显式设置 `reveal_to: true` 时在分流表中附带目的节点公钥以启用直连。直连开流失败立即透明回退中继路径一次。
- **直连对端校验**：会话对端为成员节点时，接收方自行核对 `from == 会话对端`、`to == self`，且强制要求附带有效的 Workspace 成员证书并核验其中 `role_caps`（`tcp` 需 `ingress`，`task` 需 `submitter`），确保权限判定与路径无关。

---

## 7. 安全模型与后量子认证授权

### 7.1 信任边界与各组件可见性

| 组件 | 看得到 | 看不到 / 绝不能做到 |
| --- | --- | --- |
| **`agentserver`** | 目录、用户、分组、路由表、策略、服务定义、节点在线位置、查询元数据、全部加密保存的密钥 | 任何数据面字节流（不在数据路径上）；不能伪造任何 `agentd` 节点签名（无节点私钥） |
| **`agentedge`** | 仅所服务 Workspace 的通配证书私钥（内存）；经由它终结的 HTTP 服务明文 | 节点控制流、Join Token、其他非 HTTP 流量（Egress/SSH/Task）；**硬性禁止**消费 Join Token、上报节点状态或调用 `ReportNodeMessage` |
| **`agentrelay`** | 所连节点会话、控制流内容、非 HTTP 流的元数据与密文（TLS/SSH）及任务明文 | **零 Workspace 通配 HTTPS 私钥**（硬性禁止读取）；不能伪造 Workspace 签名的控制消息、不能伪造节点 `Open`/任务/输出签名、不能将任务或服务流改道至签名绑定外的节点 |
| **CDN（可选）** | 外部连接元数据 | 节点与 Relay 间的后量子加密会话密文 |
| **消费侧 / 提供侧节点** | 自身参与的流 | 节点间互不信任；提供侧仅凭独立验签与生效策略决定是否放行 |

### 7.2 控制面后量子认证与授权（Kubernetes 范式）

`ControlService`（`agentrelay` / `agentedge` → `agentserver`）完整对齐 Kubernetes 的 **Bootstrap Token → CSR 自动轮换短期凭证 → RBAC + Node Authorizer 最小权限硬隔离** 架构，并原生采用 **Go 1.27 标准库 NIST 后量子密码套件**（`crypto/mlkem`、`crypto/mldsa`、`crypto/x509`、`crypto/tls`，**零第三方密码依赖**）：

1. **后量子传输加密（抵御「先截获后解密」）**：
   - `ControlService` gRPC 底层强制 TLS 1.3，密钥交换优先并限定混合后量子算法 **`X25519MLKEM768`**（FIPS 203，可选 `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`）。
2. **认证层（`ML-DSA-65`，FIPS 204，NIST Level 3）**：
   - `agentserver` 内置一对 **`ML-DSA-65` 控制面私有 CA**（私钥种子 32 B 经 `state_key` 密封存于 PostgreSQL；公钥 1,952 B，签名 3,309 B）。
   - **Bootstrap 注册与无缝轮换**：新 Relay 或 Edge 首次启动凭一次性或引导 `Bootstrap Token` 调用 `Enroll` 提交本机生成的 **`ML-DSA-65` CSR**；控制面签发携带 `SPIFFE URI SAN`（`spiffe://<domain>/relay/<name>`、`spiffe://<domain>/edge/<name>`）的短期 X.509 证书（默认 7 天，寿命过半自动调用 `Enroll` 轮换）。
   - **模式 A：端到端 `ML-DSA-65` mTLS（推荐，直连或经 `TLSRoute` Passthrough）**：直接由 Go `crypto/tls` 完成 `X25519MLKEM768` + `tls.MLDSA65` 双向证书认证，不要求中间网关解析 ML-DSA。
   - **模式 B：短期 `ML-DSA-65` 签名 Bearer Token（穿透七层 `GRPCRoute` / CDN）**：当控制口置于终结 TLS 的七层反代之后时，对齐 K8s ServiceAccount Token 机制，通过 gRPC Metadata `authorization: Bearer <token>` 传递 `ML-DSA-65` 签名的短期令牌（默认 1 小时，含 `sub`、`groups`、`exp`、`jti`，过半自动刷新）。
3. **授权层（RBAC + Node Authorizer 硬隔离）**：
   - 控制面 gRPC 拦截器按已认证身份强制执行角色边界，确保单类组件沦陷无法横向越权：

| 系统组 | 身份主体 | 允许调用的 RPC 与数据范围 | 硬性禁止（Hard-Denied） |
| --- | --- | --- | --- |
| **`system:relays`** | `spiffe://<domain>/relay/<name>` | `Enroll`（自续签）、`Lookup`（节点/Join/选路预检/自身证书）、`ReportNodeMessage`、`RenewLease`（仅限汇报自身 `<name>`）、`Watch`（仅限自身单域名 TLS、`RelayCert`、`RelayInvalidate`、`Deliver`、Edge/Peer 名册） | **严禁读取任何 Workspace 通配证书 `*.<ws>` 私钥**；严禁汇报或覆盖其他 Relay 的租约 |
| **`system:edges`** | `spiffe://<domain>/edge/<name>` | `Enroll`（自续签）、`Lookup`（仅限 HTTP Service 鉴权与选路）、`RenewLease`（仅限汇报自身 `<name>` 存活）、`Watch`（仅限 `WorkspaceCerts`、`RelayInvalidate`、在线 Relay 名册） | **严禁消费 Join Token**；严禁上报节点在线状态；严禁调用 `ReportNodeMessage` |

*全链路后量子说明*：`agentd` 已彻底移除 Ed25519 与 `flynn/noise`，从外层 HTTPS TLS 1.3（`X25519MLKEM768`）、控制面 gRPC / `Relay ↔ Edge` 通道（`X25519MLKEM768` + `ML-DSA-65` SPIFFE mTLS）到节点数据面会话与全部协议签名（Hybrid `X25519 + ML-KEM-768` + `ML-DSA-65`）均已全链路后量子化。

### 7.3 数据面策略执行点

| 执行点 | 核心校验 | 失败动作 |
| --- | --- | --- |
| **`ingress`** | 仅将分流表 `via` 与服务域名交下一跳，签名 `Open` | 其余直连或 RST |
| **`agentrelay` + 控制面** | 本地验签、`from == 会话公钥`、防重放；调 `Lookup` 选路、查角色上限、以目标策略预检；校验对端名册 | 返回错误 `Ack` |
| **`agentedge` + 控制面** | 公网剥离伪造 `X-Agentd-Peer*`；成员路径仅信受信任 Relay 传入身份；调 `Lookup` 核对 HTTP 服务策略 | 返回说明页 / 403 |
| **`egress`** | 独立验签、核对 `to` 与防重放、验成员证书、执行 `(谁, proto, 域名, 端口)` 策略、复核首包 SNI / `SSH-` | 错误 `Ack` 或 `Reset()` |
| **`service (ssh)`** | 独立验签、验成员证书、执行 `(谁, service)` 策略 | 错误 `Ack` |
| **`service (http)`** | 校验 `from ∈ Welcome.edges && to == self`（不二次校验终端访客） | 错误 `Ack` |
| **`executor`** | 独立验签（含完整 `function_call`）、`task.executor == self`、防重放与 `(from, call_id)` 去重、AST 解析、执行 `(谁, argv 前缀, stdin/shell)` 策略、签名返回输出 | 返回错误输出 |
| **`submitter`** | 验证 `executor` 对 `function_call_output` 的签名 | 报「结果未知」 |

### 7.4 `executor` 命令隔离

- 主进程永远以普通登录用户运行（macOS LaunchAgent / Linux `systemd --user`），`elevator` 与 `executor` 彻底隔离。
- 拒绝 shell 语法展开，策略匹配的 `argv` 即实际 `exec` 的 `argv`，可执行文件路径锁定在策略规则中。
- `stdin` 与 `shell` 默认关闭且需显式授权；`workdir`、环境变量白名单、并发数、超时与 1 MiB 输出上限强制约束；每次调用落盘不可篡改格式的审计日志。

### 7.5 密钥与凭据清册

| 密钥 / 凭据 | 存储位置 | 用途 | 泄露影响与处置 |
| --- | --- | --- | --- |
| **控制面 `ML-DSA-65` CA 私钥** | `agentserver` PG（`state_key` 密封） | 签发 Relay/Edge 短期 mTLS 证书与 Bearer Token | 轮换 CA 根证书并重新签发内部组件凭证 |
| **Relay / Edge `ML-DSA-65` 凭证** | 各组件内存/本地短期文件（7 天轮换） | 向 `ControlService` 认证身份 | 吊销并轮换；权限受 `system:relays` / `system:edges` 硬隔离 |
| **节点 `ML-DSA-65` 私钥** | 各 `agentd` 实例 `node.key`（32 B seed，0600） | PQ 会话双向认证；签 `Open`/任务/输出 | 仅影响单节点；在控制台移除该节点即即时吊销 |
| **Relay / Edge `ML-DSA-65` 私钥** | 各 Relay / Edge 主机（32 B seed） | 数据面 PQ 会话认证；Edge 签发服务流 | 在控制面注销该实例、推送名册更新即隔离 |
| **组 / Workspace `ML-DSA-65` 私钥** | `agentserver` PG（密封） | 签发成员证书、控制消息 `Signed` 信封与 `RelayCert` | 组私钥可单独轮换；Workspace 私钥轮换需提供双钥并行期并更新成员 `workspace.public_key` |
| **Workspace 通配 TLS 私钥** | `agentserver` PG（密封）；**仅 `agentedge` 内存** | 终结 `*.<ws>` 公网与成员 HTTPS | 立即经 ACME 吊销并重签 |
| **Relay 单域名 TLS 私钥** | `agentserver` PG（密封）；仅对应 `agentrelay` 内存 | 终结 `relay-N.<domain>` HTTPS | 立即吊销并重签 |
| **DNS / EAB / OIDC 凭据** | `agentserver` PG（密封，API write-only） | ACME DNS-01、公网 DNS 记录、OIDC 登录 | 使用最小 zone 权限令牌；泄露即在对应云厂商吊销轮换 |
| **Join Token** | PG 仅存 SHA-256 哈希 | 一次性短 TTL 节点接入 | 消费即作废，绑定角色上限 |

### 7.6 威胁与应对

| 威胁场景 | 风险边界与防御措施 |
| --- | --- |
| **单个 `agentrelay` 被攻破** | 拿不到任何 Workspace 通配 HTTPS 私钥（`system:relays` 硬隔离）；伪造不了控制面 `Signed` 消息和节点签名；无法将任务或 SSH 服务流改道至他处；控制面注销该 Relay 并广播名册更新即可隔离。 |
| **单个 `agentedge` 被攻破** | 无法消费 Join Token、无法冒充节点发控制消息（`system:edges` 硬隔离）；影响范围限于 HTTP 服务明文与通配证书，可立即移除副本并重签证书。 |
| **消费侧设备（笔记本）被攻破** | 仅能访问被明确授权的能力；提供侧按字面域名/协议、argv 前缀、`stdin`/`shell` 默认关闭严格限权。 |
| **成员离组后残留证书** | 吊销记录随 `Update` 即时推送至全网节点，且成员证书默认 1 小时自动过期。 |
| **重放攻击** | 会话握手依赖单调递增 TAI64N 时间戳；`Open` 依赖 5 分钟时间窗 + `(from, nonce)` 去重；任务额外按 `(from, call_id)` 去重。 |
| **恶意 `ingress` 伪报域名或协议** | `egress` 强制复核真实 ClientHello SNI 与头部一致、SSH 首行以 `SSH-` 开头。 |
| **公网扫描与自环** | 未完成握手的连接 5 秒断开并限速；`agentd` 全部自身出站流量绑定物理接口绕过 TUN。 |

---

## 8. 管理面 RBAC、配置与运维

### 8.1 管理面 RBAC

管理面在 API 路径、鉴权模型与控制台视图上严格拆分为 **Instance Scope** 与 **Workspace Scope**，两套接口不共享 operation：

- **Instance Admin API（`/api/v1/admin/*`，`docs/agentserver-openapi.yaml`，文档 `/api/admin/openapi.json`）**：
  - 仅接受 `instance_admin`（经配置 `instance_admin_emails` 匹配的 OIDC 用户，或初始 Bootstrap `AdminToken`）。
  - 严格限定于实例级基础设施资源：**server**、**status**、**domains**、**dns-providers**、**certificate-issuers**、**auth-providers**、**users**（按已验证 canonical email 归并多 IdP `UserIdentity`）、**relays**（创建并签发绑定一次性 Token）、**certificates**、**jobs**、**audit/events**，以及全局 **workspaces**（创建/查看/删除及初始 `members` 引导）；**不包含**单 workspace 内部的 `tokens / nodes / groups / routes / policies / services` 路由，前端 Admin mode 亦不展示 Workspace 选择器与子菜单。
- **Workspace User API（`/api/v1/workspaces` 与 `/api/v1/workspaces/*`，`docs/agentserver-user-openapi.yaml`，文档 `/api/workspaces/openapi.json`）**：
  - 精确挂载于独立前缀 `/api/v1/workspaces`（与 `/api/v1/admin/*` 和 `/api/v1/join/*` 路由零重叠、零共用 Handler）。
  - 仅接受 OIDC Bearer Principal，按 `workspace_members(user_id, role)` 判定可见性与操作权限；`GET /api/v1/workspaces` 严格仅返回当前用户所属的 Workspace，承接完整的 `members`、`tokens`、`nodes`、`groups`、`routes`、`policies`、`services` 管理，对无权限或不存在的资源统一返回 `404`。
  - Workspace 用户成员与 `agentd` 节点是两类独立实体，用户角色定义如下：

| Workspace 角色 | 权限范围 |
| --- | --- |
| **`owner`** | 管理 Workspace 成员与角色（至少保留一名 owner）、Workspace 设置、全部运行配置及本 Workspace 审计事件 |
| **`maintainer`** | 管理路由表、中央策略、分组、节点角色上限、Join Token、证书及本 Workspace 审计事件；不可管理成员 |
| **`member`** | 只读查看本 Workspace 的目录、服务、路由、策略与证书状态；无审计读取权限 |

所有 OpenAPI operation 均标注 `x-audience`（`web_user` / `agentd`）与 `x-authorization`，严格区分人机访问边界。

### 8.2 实体标识、状态机与不可变审计

- **统一 UUID 主键**：所有持久化实体（Workspace、Node、Group、Route、Policy、Service、Relay、Edge、Token、User、Domain、DNS/Cert Provider、Certificate、Membership）均以服务端生成的 UUID `id` 作为不可变主键；`name` / `subject` 仅作可读索引。
- **独立状态机与软删除**：每类实体拥有独立的 `status` 状态机（完整定义见 OpenAPI 顶层 `x-state-machines`，如 Certificate：`pending → ready → renewing → expired/revoked`；Workspace：`provisioning → active → deleting → deleted`；Join Token：`active → used/expired/revoked`）。所有实体采用软删除，统一终态为 `deleted`，默认列表过滤但保留历史审计引用。
- **不可变 `AuditEvent`**：所有写操作（API POST/PUT/PATCH/DELETE、Join Token 原子消费、节点/组件状态变迁、证书签发/续期/吊销及后台 ACME/DNS 任务）均追加写入只读审计表，记录 `actor`、`action`、`resource_type`、`resource_id`、`workspace_id`、`request_id`、结果与脱敏 metadata（私钥、令牌、凭据永不入库）。

### 8.3 配置文件参考

所有配置文件统一使用 Kubernetes 风格的 `apiVersion: agentd/v1` 与 `kind`，顶层字段直接平铺：

#### `AgentserverConfiguration`

```yaml
apiVersion: agentd/v1
kind: AgentserverConfiguration
admin_listen: ":7800"                                # Web REST (Admin/User/Join/OIDC) + Console
grpc_listen: ":8443"                                 # ControlService gRPC (TLS 1.3 X25519MLKEM768 + ML-DSA-65)
admin_token_env: AGENTSERVER_ADMIN_TOKEN             # 初始 Bootstrap instance_admin 令牌
database:
  url_env: AGENTSERVER_DATABASE_URL                  # PostgreSQL（多副本共享）
state_key_env: AGENTSERVER_STATE_KEY                 # AES-256-GCM 密钥盒主密钥
control_auth:
  mode: mtls                                         # mtls（直连/TLSRoute）| bearer（过 L7 GRPCRoute/CDN）| both
  bootstrap_token_env: AGENTSERVER_BOOTSTRAP_TOKEN   # Relay/Edge 首次 Enroll 引导令牌
  cert_ttl: 168h                                     # ML-DSA-65 短期证书有效期（7 天，过半自动轮换）
  bearer_ttl: 1h                                     # ML-DSA-65 短期 Bearer 有效期
relay_cert_ttl: 720h                                 # Workspace 签名 RelayCert 有效期（过半自动续签）
instance_admin_emails: ["admin@example.com"]
auth_providers:
  - name: corp
    kind: oidc
    issuer: "https://login.example.com"
    client_id: agentserver
    client_secret_env: OIDC_CLIENT_SECRET
    scopes: [openid, profile, email]
# domains、dns_providers、certificate_issuers 既可在配置中引导，也可在 Admin Web 控制台动态管理并加密落库
```

#### `AgentedgeConfiguration`

```yaml
apiVersion: agentd/v1
kind: AgentedgeConfiguration
name: edge-1                                         # 多副本可自动拼接 Pod 名，如 edge-<pod>
listen_https: ":443"                                 # 公网 *.ws HTTPS 入口
listen_http: ":80"                                   # 可选：全量 301 跳转 HTTPS
listen_member_internal: ":8444"                      # 仅向受信任 Relay 开放的成员 HTTP 内部接入端口
listen_ops: ":9090"                                  # /healthz, /readyz, /metrics（与用户路由隔离）
key_file: /var/lib/agentedge/edge.key                # ML-DSA-65 数据面密钥（32 B seed，用于 SESSION_EDGE 与签 StreamOpen）
control:
  grpc_addr: "ctrl.agentsrv.example.com:8443"
  auth_mode: mtls                                    # mtls | bearer
  bootstrap_token_env: AGENTEDGE_BOOTSTRAP_TOKEN
  ca_file: /etc/agentedge/control-ca.pem             # ML-DSA-65 控制面 CA 根证书
cache: { ttl: 60s, max_entries: 100000 }
```

#### `AgentrelayConfiguration`（独立部署，凭控制面签发的一次性绑定 Token 接入）

```yaml
apiVersion: agentd/v1
kind: AgentrelayConfiguration
listen: ":443"                                       # /.well-known/agentd, /healthz, /readyz, /ws, /up, /x/
key_file: /var/lib/agentrelay/relay.key              # ML-DSA-65 数据面密钥（32 B seed，首次启动自动生成并持久化）
control:
  grpc_addr: "ctrl.agentsrv.example.com:8443"
  auth_mode: mtls                                    # mtls | bearer
  join_token_env: AGENTRELAY_JOIN_TOKEN              # 控制面 POST /api/v1/admin/relays 签发的一次性绑定 Token（首次 Enroll 原子消费）
  ca_file: /etc/agentrelay/control-ca.pem            # ML-DSA-65 控制面 CA 根证书（或 ca_fetch_url）
# name、domain、url 与单域名公网 TLS 证书均由 agentserver 在 Enroll 与 Watch 中权威下发，
# 无需在 Relay 本地挂载静态 tls.crt/tls.key；加载有效证书后 /readyz 变 200 并随 RenewLease(ready=true) 放量。
transports: { ws: /ws, xhttp: /x, httpupgrade: /up }
cache: { ttl: 60s, max_entries: 100000 }
stun: ":3478"                                        # 可选：P2P 反射地址
```

#### `AgentdConfiguration`（多实例目录与典型角色）

默认实例目录 `~/.agentd/`（Windows `%USERPROFILE%\.agentd\`，权限 `0700`），多实例目录 `~/.agentd/instances/<name>/`（通过 `agentd -i <name>` 或 `AGENTD_INSTANCE` 切换），各实例包含独立的 `config.yaml`、`node.key`、`agentd.sock`（Windows 命名管道 `\\.\pipe\agentd[-<name>]`）、`state/`、`logs/` 与 `audit.log`。完整字段说明见 `docs/agentd-config.yaml`。

```yaml
# 示例 1：laptop（ingress + submitter）
apiVersion: agentd/v1
kind: AgentdConfiguration
metadata: { name: laptop }
workspace:
  domain: home.agentsrv.example.com
  public_key: "Rt7aB…"                               # 唯一信任根
  transport: { type: ws }                            # ws（默认）| xhttp | httpupgrade | auto
roles:
  ingress:
    enabled: true
    http:   { enabled: true, address: 127.0.0.1, port: 7890 }
    socks5: { enabled: true, address: 127.0.0.1, port: 7891 }
    tun:    { enabled: true, capture: all }          # all | fakeip；需安装 elevator，每设备仅一实例开启
    fallback: direct
  submitter:
    enabled: true
    mcp: { address: 127.0.0.1, port: 7900 }
p2p:
  enabled: false
```

```yaml
# 示例 2：dorm（egress，本地自管策略）
apiVersion: agentd/v1
kind: AgentdConfiguration
metadata: { name: dorm }
workspace: { domain: home.agentsrv.example.com, public_key: "Rt7aB…" }
roles:
  egress:
    enabled: true
    policy_source: local
    policies:
      - { public_key: "QmX9v…", action: allow, proto: tls, domains: [{ kind: suffix, value: ucas.edu.cn }] }
      - { public_key: "QmX9v…", action: allow, proto: ssh, domains: [{ kind: suffix, value: ucas.edu.cn }] }
      - { public_key: "*",      action: deny,  proto: tls, domains: [{ kind: domain, value: login.ucas.edu.cn }] }
```

```yaml
# 示例 3：homepc（service）
apiVersion: agentd/v1
kind: AgentdConfiguration
metadata: { name: homepc }
workspace: { domain: home.agentsrv.example.com, public_key: "Rt7aB…" }
roles:
  service:
    enabled: true
    servers:
      - { name: nas,    proto: http, target: { host: 127.0.0.1, port: 8080 } }
      - { name: homepc, proto: ssh,  target: { host: 127.0.0.1, port: 22 } }
    policy_source: local
    policies:
      - { public_key: "hC3Qm…", action: allow, service: nas }
      - { public_key: "hC3Qm…", action: allow, service: homepc }
```

```yaml
# 示例 4：office（executor，策略由控制面托管 + 本地 deny 刹车）
apiVersion: agentd/v1
kind: AgentdConfiguration
metadata: { name: office }
workspace: { domain: home.agentsrv.example.com, public_key: "Rt7aB…" }
roles:
  executor:
    enabled: true
    policy_source: server
    description: 公司机器，已登录 lark-cli
    policies:
      - { public_key: "*", action: deny, shell: true }
    workdir: /Users/me/work
    env: { passthrough: [HOME, PATH, LANG, TERM] }
```

### 8.4 CLI 与管理入口

```
# 客户端 CLI（经实例目录 agentd.sock 通信）
agentd [-i <实例名>] run                          前台运行守护进程
agentd [-i <实例名>] service install|uninstall    安装/卸载用户级系统服务（LaunchAgent / systemd --user）
agentd elevator install|uninstall                 安装/卸载设备级特权助手（仅 TUN 模式需要）
agentd [-i <实例名>] join --server <url> <token>  加入 workspace（先只读查询候选 Relay 并测速）
agentd [-i <实例名>] leave                        退出 workspace（保留 node.key）
agentd [-i <实例名>] key show                     展示密钥形式与名字形式两个 agentd:// URI
agentd [-i <实例名>] peers                        查看目录中的节点、组与 workspace 公钥
agentd [-i <实例名>] connect <host> <port>        SSH ProxyCommand 入口（接管 stdio）
agentd [-i <实例名>] reload                       热重载本地配置与策略（不断连）
agentd [-i <实例名>] status                       查看主 Relay、在线节点、分流表版本、直连与 ECH 统计
agentd [-i <实例名>] routes                       查看当前分流表与服务列表
agentd [-i <实例名>] task exec <exec> -- <cmd>    执行一次 exec_command
agentd [-i <实例名>] task stdin <exec> <sid> ...  向进行中会话发送 write_stdin
agentd [-i <实例名>] task sessions <exec>         列出当前调用方在目标 executor 上的活跃会话
agentd [-i <实例名>] task cancel <exec> <sid>     主动取消指定 session_id 的运行中会话
agentd [-i <实例名>] mcp                          启动 stdio MCP Server（遵循 MCP 2025-06-18 规范）

# 服务端二进制（纯服务进程，全部运维与业务管理走 REST API 与 Web Console）
agentserver run [-c config.yaml]
agentserver backup <file> [-c config.yaml]        导出加密状态库备份
agentserver version

agentedge run [-c config.yaml]
agentedge version

agentrelay run [-c config.yaml]
agentrelay key show [-c config.yaml]
agentrelay version
```

### 8.5 技术选型与仓库布局

- **语言与运行时**：Go 1.27+（零第三方依赖原生使用 `crypto/mlkem`、`crypto/mldsa`、`crypto/x509`、`crypto/tls`）。
- **核心依赖**：
  - 控制面 RPC：`google.golang.org/grpc` + Protobuf；存储：`jackc/pgx`（PostgreSQL + `LISTEN/NOTIFY` + `FOR UPDATE SKIP LOCKED` 异步任务队列 + 幂等 `schema.sql`）。
  - 全链路后量子密码学：零第三方加密库，全部基于 Go 1.27 标准库 `crypto/mlkem`（`ML-KEM-768`）、`crypto/mldsa`（`ML-DSA-65`）、`crypto/ecdh`（`X25519`）、`crypto/hkdf`、`crypto/tls`（`X25519MLKEM768`）与 `golang.org/x/crypto/chacha20poly1305`；多路复用：libp2p `go-yamux v5`。
  - 网络与 TUN：gVisor netstack + `wireguard-go/tun` + `miekg/dns`；QUIC：`quic-go`。
  - 证书与 DNS：`golang.org/x/crypto/acme` + Cloudflare API + `tencentcloud-sdk-go`（DNSPod API 3.0）。
  - API 与前端：`oapi-codegen` strict server + OpenAPI 派生的 TypeScript / 严格官方 shadcn/ui（Tailwind v4）Web Console；MCP：官方 Go SDK（MCP 2025-06-18）；命令解析：`mvdan.cc/sh/v3/syntax`。

仓库布局：

```
cmd/agentd               客户端守护进程、CLI 与 elevator 入口
cmd/agentserver          无状态多副本控制面（REST + Console + gRPC ControlService + Async Jobs）
cmd/agentedge            无状态多副本 HTTP 服务边缘
cmd/agentrelay           纯 Hub 节点中继
internal/transport       ws / xhttp / httpupgrade / p2p 统一字节流抽象
internal/session         Hybrid X25519+ML-KEM-768 + 双向 ML-DSA-65 握手、AEAD 分帧、Rekey、yamux、保活、重连
internal/wire            Protobuf 编解码、ML-DSA-65 域分离签名与防重放窗口
internal/pqc             控制面与内部通道 ML-DSA-65 CA、CSR、SPIFFE mTLS 配置与短期 Bearer 签发/验证
internal/identity        ML-DSA-65 静态密钥（32 B seed）、目录、动态 Relay 发现 join、RelayCert 验证
internal/jobs            PostgreSQL 持久化三阶段（PRE_CHECK → EXECUTE → POST_CHECK）异步任务引擎
internal/sniff           TLS ClientHello / SSH 首行 / QUIC Initial 解析
internal/ingress         dispatcher、HTTP/SOCKS5/connect、TUN(netstack)、Fake-IP DNS、决策日志
internal/elevator        跨平台特权助手（macOS / Linux / Windows）
internal/egress          egress 策略、解析拨号、协议复核
internal/service         节点侧 HTTP 反代与 SSH 透传
internal/task            Codex tool call（exec/stdin/sessions/cancel）、AST 命令解析、MCP ToolAnnotations、去重与审计
internal/agent           端侧守护进程编排、动态 join、stdio MCP 2025-06-18 Server 与配置热重载
internal/control         coordinator、routing、policy 渲染/预检、ACME/DNS 异步任务处理器、gRPC ControlService、Lease/Watch、REST API
internal/edge            无状态 HTTP 边缘：SNI TLS 终结、公网/成员双入口（:8444 PQ mTLS）、SESSION_EDGE 拨号与反代
internal/relay           纯 Hub：节点会话、控制流终结、Forwarder、SESSION_RELAY_PEER、答案缓存、STUN
internal/store           PostgreSQL 单一幂等 schema.sql、AES-256-GCM 密钥盒、Lease、async_jobs 队列、事件版本号与审计
internal/sim             单进程多组件全链路仿真与集成测试框架
proto/agentd/v1          wire.proto（数据面）与 control.proto（ControlService gRPC）
deploy/helm/agentd       控制面核心 Helm Chart（多副本 agentserver、多副本 agentedge、PostgreSQL 与网关路由；不含 Relay）
deploy/helm/agentrelay   独立中继 Helm Chart（按地域/云商独立部署单个 agentrelay，凭控制面一次性绑定 Token 接入）
docs/                    design.md、protocol.md、architecture-comparison-and-methodology.md、OpenAPI 规范与配置参考
```

### 8.6 部署与运维要点

- **核心控制面与 Relay 彻底拆分部署**：
  - `deploy/helm/agentd` 仅部署中心控制面（`agentserver` 多副本 + `agentedge` 多副本 + 可选 `PostgreSQL`），Brand-New 安装时不预设任何外部 DNS Provider、Certificate Issuer、Domain 或 Relay。
  - 管理员在控制台依次完成 **DNS Provider（`ready`）→ Certificate Issuer（`ready`）→ Domain（`ready`）** 配置后，再在控制台创建 Relay 获取一次性绑定 Token，并使用独立的 **`deploy/helm/agentrelay`** Chart（或裸机/Docker 容器）按地域独立部署与接入。
- **Kubernetes Gateway API 暴露模式**：
  - `agentserver` 管理口使用 `HTTPRoute`；控制面 gRPC 优先内网直连或经 `TLSRoute` Passthrough（启用端到端 `ML-DSA-65` mTLS），经 L7 `GRPCRoute` 时切换短期 `ML-DSA-65` Bearer 模式。
  - `agentedge` 作为多副本 Deployment 挂载在通配 `TLSRoute`（`*.*.agent.<domain>`）之后。
  - 每个 `agentrelay` 作为独立 Helm release / 主机部署单元，挂载在各自精确域名的 `TLSRoute`（`relay-N.<domain>`）或独立 LoadBalancer 之后，持久化各自的 `ML-DSA-65` 私钥种子（32 字节），无需本地挂载公网 TLS Secret。
- **高可用与升级顺序**：`agentserver` 多副本与 `agentedge` 多副本均可直接滚动升级零中断；协议字段只增不改，版本协商取交集。升级顺序为 `agentserver` → `agentedge` / `agentrelay` → `agentd`。
- **备份与时钟**：`agentserver backup` 导出的 PostgreSQL 数据包含除节点私钥外的全部密封密钥，备份文件必须加密保管；`agentedge` 与 `agentrelay` 无持久业务状态，无需备份（仅需保留 Relay 密钥 Secret）。全网节点与服务端应启用 NTP，启动时校验时钟偏差并告警。
- **故障自愈**：单个 `agentserver` 或 `agentedge` 副本宕机由负载均衡无感切换；单个 `agentrelay` 宕机时，连在其上的 `agentd` 实例自动从 `Welcome.relays` 切换至池中其他 Relay，控制面租约更新并广播失效即可恢复互通。

---

## 9. 后续扩展方向

以下能力在架构与协议上已预留清晰扩展点，按需独立演进：

1. **P2P 直连落地**：按 6.8 节落地 `p2p` transport（STUN/探测/QUIC）、按次信令、路由 `reveal_to` 开关与成员证书 `role_caps` 核验。
2. **边缘 OIDC 人类登录（`user:` / `usergroup:` 主体）**：在 `agentedge` 侧接入 Workspace 级 OIDC 认证，为公网浏览器提供免装 `agentd` 的按人授权访问（类似 Cloudflare Access）。
3. **控制面域名集合（`kind: set`）**：在 `agentserver` 定义可复用的命名域名集合（如 `set:campus`），渲染给节点时仍展开为字面模式，保持节点侧零目标组复杂度。
4. **短指纹身份标识优化**：当前全链路已完成 `ML-DSA-65` + `X25519/ML-KEM-768` 后量子化；后续可按需支持 `agentd://<sha256短指纹>` 缩写显示与节点间端到端加密。
5. **多出口故障切换与高级能力**：同一路由目标配置多 `egress` 主备/就近选路；扩展 `executor` 支持更多 Codex 工具（如 `apply_patch`、远端 MCP 工具）及 OS 级沙箱（macOS `sandbox-exec` / Linux namespaces）；多实例同机 TUN 跨域协作。

---

## 附录 A：SSH 可行性研究

结论：可行，且比 TLS 更简单。SSH 客户端首行是明文 ASCII `SSH-2.0-…\r\n`，前 4 字节即可判定协议；唯一挑战在于 SSH 协议本身不携带目的主机名，因此域名必须由客户端侧提供：`ProxyCommand` 的 `%h`、SOCKS5 / HTTP CONNECT 请求域名，或 TUN 模式的 Fake-IP 映射。

### A.1 协议事实（RFC 4253）

- §4.2：双方均须发送标识串 `SSH-protoversion-softwareversion SP comments CR LF`（最长 255 字节，不含 NUL）。服务端允许在标识串前发送其他文本行，客户端不允许。
- §4 / §5.2：客户端发起 TCP 连接，且允许在收到服务端标识串之前即发送自身标识串与后续数据。
- §8：双方标识串（去 CRLF）参与密钥交换哈希计算，因此中继必须**逐字节原样透传**，不得修改换行、注释或插入任何内容。

### A.2 主流客户端首包行为调研

| 客户端 | 是否先发标识串 | 源码依据 |
| --- | --- | --- |
| **OpenSSH `ssh`** | 是 | `kex.c` `kex_exchange_identification()`：6.2+ 起 SSH-2-only 立即发送自身 banner 以省 RTT |
| **Windows OpenSSH** | 是 | 同源 `kex.c` |
| **Go `golang.org/x/crypto/ssh`** | 是 | `transport.go` `exchangeVersions()` 先写后读 |
| **PuTTY 0.83** | 默认是 | `ssh/verstring.c` 仅配置含 SSH-1 或 `sshbug_dropstart` 时先等服务端 |
| **libssh2** | 是 | `session.c` `session_banner_send` 先于 `session_banner_receive` |
| **paramiko** | 是 | `transport.py` 先写 `local_version` 再 `_check_banner()` |
| **Dropbear `dbclient`** | 是 | `cli-session.c` 先发标识串且直接发 `KEXINIT` |

### A.3 行业先例

- **cloudflared**：`ProxyCommand cloudflared access ssh --hostname %h` 按域名走 WebSocket 隧道，服务端按 `ssh` 类型补 22 端口直通 `sshd`，服务端零改动。`agentd connect %h %p` 采用相同模式。
- **ssh_config(5)**：`ProxyCommand` 将 `%h` 原样传递未解析主机名，直接读写 stdin/stdout；`ProxyCommand` 与 `ProxyJump` 互斥，跳板机需在其自身 `Host` 段中配置。

### A.4 对架构设计的要求

- **首包判定**：按前 4 字节 `SSH-` 判定；命中 Fake-IP 且目的端口为 22 时无需等待客户端首字节即按 `proto: ssh` 处理。
- **禁止阻塞服务端方向**：`egress` 策略通过后立即拨号并回传服务端 banner，仅在客户端首行到达时复核 `SSH-` 前缀，以兼容极少数先等服务端 banner 的旧客户端。
- **无空闲超时与保活**：SSH 流不设应用层空闲超时，依赖底层 yamux 30 s ping、出站 TCP keepalive 与 `TCP_NODELAY` 保障交互体验；端口转发、Agent 转发、SCP/SFTP 均复用同一条 SSH TCP 通道，无需额外路由规则。
