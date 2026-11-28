# QUIC 换网续传 + 会话票据恢复演练台

一个本地演练环境，包含两个相互独立、可分别操作的 QUIC 演练：

1. **换网续传演练**：网页发起一笔多段 QUIC 上传；上传中途切换 UDP 转发器面向
   QUIC 服务端的源端口，模拟 NAT/终端换网后的地址变化。新路径必须等服务端通过
   QUIC `PATH_CHALLENGE` / `PATH_RESPONSE` 验证后，页面才显示“切换成功”；超时未
   验证则转发器退回旧源端口。两种结果都保持同一条 QUIC 连接并续完所有分段，服
   务端按分段键幂等去重，同一段只执行一次落盘写入。
2. **会话票据恢复演练（握手专用）**：先做一次真实 QUIC 握手拿到服务端签发的
   TLS 会话票据并断开；单独重启接收端后，用同一张票据从网页同时发起两次新连
   接。服务端票据登记是权威判定来源：票据有效且未用时，恰好一次连接恢复会话，
   另一次在同一次连接尝试内完成完整握手；票据已用、过期或服务端查无记录时，两
   次都走完整握手。再次重启接收端后，用过的票据仍按“已用”处理。页面逐次显示
   “恢复会话 / 完整握手 / 握手失败”。该演练只做握手，不发送应用数据，原上传与
   换网功能照常可用。

## 快速开始（Docker Compose）

```bash
docker compose up --build
```

打开：

```text
http://localhost:8080
```

页面上有两个一键场景：

1. **成功切换（新路径不丢包）**：新源端口很快出现在服务端“已验证端口”中。
2. **超时退回（新路径全丢包）**：试切端口的报文被转发器丢弃，等待验证超时后
   自动退回旧端口，并沿原 QUIC 连接续传。

也可以在“高级参数”里调整分段数、分段大小、切换点、验证超时和新路径随机丢包率。

页面下方另有**会话票据恢复演练**面板：一键完成“取票 → 重启接收端 → 并行两次
重连 → 再次重启后再用票”，并逐次显示恢复会话/完整握手/握手失败，详见后文
「会话票据恢复演练」。

## 服务拓扑

```text
浏览器
  │  HTTP / 轮询
  ▼
web（FastAPI + aioquic 客户端 + 演练编排器）
  │  QUIC 目的地址始终是 relay:8443
  ▼
relay（FastAPI 控制面 + 异步 UDP 转发器）
  │  面向 quic-server 的 egress 源端口：old ──切换──▶ trial/new
  ▼
quic-server（aioquic 服务端 + FastAPI 状态/接收计数 API + /data 落盘）
```

Compose 中只向宿主机发布 Web 端口 `8080`；`8081`、`8082`、`4433/udp`、
`8443/udp` 仅在 Compose 网络内暴露。

## 页面显示的信息

- **切换结果**：`尚未切换 / 等待验证 / 切换成功 / 已超时退回旧端口`。
- **服务端实际对端端口**：来自 aioquic 服务端观察到的 UDP 源地址，而不是只
  显示转发器自己声称绑定的端口。
- **服务端已验证端口**：服务端 QUIC 路径验证成功后的端口集合。
- **收齐的唯一字节数 / 总字节数和进度条**。
- **已写入段数、重复分段拦截数、真实 `pwrite` 次数**。
- **QUIC ODCID**：同一演练全程不变，用于说明没有新建 QUIC 连接。
- 旧源端口、试切新端口、当前活动端口、转发器丢包计数、每段状态和事件日志。

## 关键实现

### 1. 同一条 QUIC 连接上传所有分段

`app/manager.py` 中的编排器调用一次 `aioquic.asyncio.connect(...)`，随后所有
分段都通过该 `QuicConnectionProtocol.create_stream()` 打开的 QUIC stream 发送。
服务端 ACK 中带回
`QuicConnection.original_destination_connection_id`，编排器会校验所有 ACK 的
ODCID 一致。

分段协议是简单的长度前缀 JSON 头 + 原始字节：

```text
4 字节 header_length（大端） | UTF-8 JSON header | segment payload
```

每个分段包含 `drill_id`、`index`、幂等键 `segment_key`、长度、偏移和 SHA-256。

### 2. UDP 源端口切换与旧端口保留

`app/relay.py` 维护：

- 一个固定的 client-facing ingress UDP socket（Compose 内 `8443/udp`）；
- 一个 `old` egress socket，绑定临时源端口；
- 切换时新建一个 `trial` egress socket，绑定另一个临时源端口；
- 试切期间不关闭 `old`，因此可以立即回退；
- `/relay/switch` 后新报文从 `trial` 发出；
- `/relay/revert` 后恢复从 `old` 发出；
- `loss_rate=1` 或 `drop_new_path=true` 时丢弃试切路径上的报文。

QUIC 客户端的远端地址始终是 relay ingress，不感知 egress 源端口变化；这正好模
拟 NAT rebinding / 换网后对外端口变化。

### 3. 以服务端 QUIC 路径验证作为成功判据

aioquic 1.2.0 没有公开的路径迁移事件 API。`app/server.py` 中的
`ObservedQuicProtocol` 在处理完每个 UDP 数据报后读取
`QuicConnection._network_paths`（该用法集中隔离在观察者中，并在
`requirements.txt` 固定 `aioquic==1.2.0`），记录：

- 服务端最近看到的实际 `addr.port`；
- 当前主路径端口；
- 每个路径的 `is_validated`；
- `validated_ports` 集合。

当已有连接从新源端口收到非探测报文时，aioquic 会发现新路径、发送
`PATH_CHALLENGE`；客户端自动回复 `PATH_RESPONSE` 后，该路径被标记为
`is_validated=True`。编排器只有在服务端 `validated_ports` 中看到新端口，才把
状态改成 **切换成功**。

若在 `validation_timeout_ms` 内没有看到验证：

1. 编排器调用 relay `/relay/revert`；
2. 原有 QUIC stream 可在旧路径上由 QUIC 重传恢复；
3. 若应用 ACK 仍未及时返回，则取消该 stream 并用相同 `segment_key` 在新
   stream 上幂等重试；
4. 后续分段继续使用原 QUIC 连接。

### 4. 同一段不会写入两次

`app/server.py` 的 `ServerState.receive_segment()` 在每个 drill 的 asyncio 锁内
检查段索引/记录：

- 第一次收到：调用一次 `os.pwrite(...)` 和 `os.fsync(...)`，并增加
  `storage_write_syscalls`；
- 后续相同段：只增加 `duplicate_received`，返回
  `duplicate=true, storage_write_performed=false`，**不再调用 `pwrite`**。

因此即使超时后客户端重试、旧 stream 和新 stream 同时到达，也只有第一次落盘。
全部段到齐后，服务端计算整个 `upload.bin` 的 SHA-256，并与编排器预计算的期望
哈希比较。

## 主要 HTTP API

Web 编排器：

```bash
# 成功场景
curl -X POST http://localhost:8080/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"segment_count":6,"segment_size_kib":64,"switch_after":2,"loss_rate":0}'

# 超时退回场景
curl -X POST http://localhost:8080/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"segment_count":6,"segment_size_kib":64,"switch_after":2,"loss_rate":1}'

curl http://localhost:8080/api/drills/<drill_id>
```

服务端和 relay 也有独立状态接口（Compose 网络内）：

```text
GET  http://quic-server:8081/health
POST http://quic-server:8081/drills
GET  http://quic-server:8081/drills/<drill_id>
GET  http://quic-server:8081/relay/state
POST http://relay:8082/relay/reset
POST http://relay:8082/relay/switch
POST http://relay:8082/relay/revert
```

## 会话票据恢复演练（只做握手）

### 页面操作流程

打开 `http://localhost:8080`，在“会话票据恢复演练”面板点击
**开始票据演练**，编排器自动完成：

1. 对接收端做一次真实 QUIC/TLS 完整握手，收取服务端 `NewSessionTicket`
   后立即断开（不开 stream、不发应用数据）；
2. 重启接收端；
3. 用同一张票据**并行**发起两次全新 QUIC 连接；
4. 再次重启接收端，用同一张（已消费的）票据再连一次。

另有两个可选附加场景按钮：服务端查不到的票据、把票据置为过期。

### 判定规则（服务端权威）

判定不依赖客户端自述，而由接收端 `app/tickets.py` 的持久化票据登记和
aioquic 的 `HandshakeCompleted.session_resumed` 共同给出：

- 票据有效且未用：`session_ticket_fetcher` 第一次被调用时返回票据并**立即**
  把状态翻成 `used`、`fsync` 落盘 → 该连接恢复会话；
- 同一张票的第二次及以后出示、过期票据、登记里查不到的票据：fetcher 返回
  `None`，TLS 1.3 在**同一次连接尝试内**回退为完整握手（不会握手失败）；
- 重启接收端后，票据文件从 `/data/tickets/ticket-store.json` 重新加载，
  “已用/未用/有效期”全部保持，重启前签发的票据仍按原有效期使用；
- 真正连不上（例如接收端停机）才记为“握手失败”。

票据登记状态机：`issued → used`，或管理操作置为 `expired` / `revoked`。
每次握手都在接收端 `/handshakes`留痕，包含 `kind`（`resumption`/`full`）、
`ticket_status`（`used`/`expired`/`unknown`/无）、对端地址和 ODCID。

### 接收端如何被“重启”

- **Docker Compose（默认）**：web 容器挂载 `/var/run/docker.sock`，通过
  Docker Engine API 找到 `com.docker.compose.service=quic-server` 的容器并
  `POST /containers/<id>/restart`。票据文件在具名卷 `drill-data` 中，容器重启
  不丢。可用环境变量 `RECEIVER_RESTART_MODE=docker|http|auto` 控制。
- **本地无 Docker / 回退**：调用接收端 `POST /quic/restart`，在 FastAPI 进程
  内关闭并重新绑定 QUIC listener（控制面进程不退出），票据状态同样在磁盘上。
  自包含 E2E 脚本即用此模式。

### 票据与握手相关 HTTP API

```text
# Web 编排器
POST http://localhost:8080/api/ticket-drills            # 发起一次票据演练
GET  http://localhost:8080/api/ticket-drills/<id>       # 轮询每次握手结果
GET  http://localhost:8080/api/ticket-drills            # 历史列表

# 接收端（Compose 网络内，权威数据）
GET  http://quic-server:8081/tickets                    # 票据登记快照
GET  http://quic-server:8081/tickets/<ticket_id>        # 单张票据状态
POST http://quic-server:8081/tickets/<ticket_id>/expire # 管理置过期
POST http://quic-server:8081/tickets/clear              # 清空登记（再出示即未知）
GET  http://quic-server:8081/handshakes                 # 握手历史（恢复/完整）
POST http://quic-server:8081/quic/restart               # 进程内重启 QUIC listener
```

### 关键实现

- aioquic 1.2.0 的 `serve(..., session_ticket_handler=...,
  session_ticket_fetcher=...)` 负责票据签发回调与 PSK 查询回调；一次性语义在
  fetcher 内实现，无需自管票据加密密钥。
- `ObservedQuicProtocol` 在连接对象创建后包装**连接级** fetcher，记录本次连接
  出示的票据 identity（新连接的首包建连与 ClientHello 处理在同一次
  `datagram_received` 内完成，必须在连接级而非事后改 TLS 回调）。
- 票据仓库用临时文件 + 原子 `os.replace` + `fsync` 持久化，损坏文件不会阻止
  接收端启动。
- 票据演练的 QUIC 客户端默认**直连接收端** `quic-server:4433`（relay 只记忆
  单个 client_addr，接收端重启后该映射失效；本演练关注的是接收端重启而非换
  网）。需要经 relay 时设置 `TICKET_QUIC_HOST/PORT` 指向 relay。
- 票据有效期由 `TICKET_LIFETIME_SECONDS`（默认 86400 秒，与 aioquic 签发的
  `ticket_lifetime` 一致）控制。

## 本地不使用 Docker 的端到端试跑

当前仓库提供了一个自包含检查脚本，会在本机随机端口启动三个子进程，实际跑成功
切换、全丢包超时退回和重复段幂等检查：

```bash
python3 -m pip install -r requirements.txt
python3 scripts/e2e_check.py
```

也可以单独运行基础组帧单元测试：

```bash
PYTHONPATH=. python3 -m pytest -q tests/test_framing.py
```

想手动起三个本地进程（不使用随机端口脚本）时，分别运行：

```bash
python -m app.server   # QUIC/UDP 4433 + 状态 HTTP 8081
python -m app.relay    # UDP 8443 + 控制 HTTP 8082，转发到 127.0.0.1:4433
python -m app.web      # http://localhost:8080
```

## 实测结果

交付前在 Linux/Python 3.11 环境执行了：

```text
python3 -m compileall -q app scripts tests
node --check static/app.js
python3 -m pyflakes app/tickets.py app/ticket_drill.py app/web.py app/server.py \
        scripts/e2e_check.py tests/test_ticket_store.py
PYTHONPATH=. python3 -m pytest -q tests/
python3 scripts/e2e_check.py
python3 -c "import yaml; yaml.safe_load(open('docker-compose.yml'))"
```

结果：

- Python 编译通过；
- 浏览器 JavaScript 语法检查通过；
- 新增票据仓库 8 个单元测试 + 原 2 个组帧测试，共 10 个全部通过；
- 新增/改动模块 pyflakes 无告警（`app/manager.py` 有 3 处既有的类型注解告警，
  在本次改动前就存在）；
- Compose YAML 解析校验通过；
- E2E 输出 `E2E_OK`，其中票据演练覆盖：取票完整握手 → 两次重启 → 并行重连
  （恰好一次恢复、一次完整）→ 再次重启后用票仍为完整握手 → 未知/过期票据均完整
  握手；
- 额外做了**进程级**验证：直接 `SIGKILL` 接收端进程再拉起新进程，票据文件与
  “已用”状态跨进程存活（新进程 `restart_count=1`），重启后并行重连语义不变。

一次实际 E2E 摘要如下（端口和 ID 每次随机）：

```json
{
  "success": {
    "old_port": 54884,
    "new_port": 39841,
    "actual_peer_port": 39841,
    "unique_bytes": 65536,
    "storage_write_syscalls": 4,
    "duplicate_received": 0
  },
  "timeout_fallback": {
    "old_port": 43726,
    "new_port": 47848,
    "actual_peer_port": 43726,
    "unique_bytes": 65536,
    "storage_write_syscalls": 4,
    "duplicate_received": 0,
    "dropped_c2s": 21
  },
  "duplicate_idempotency": {
    "first_duplicate_flag": false,
    "second_duplicate_flag": true,
    "storage_write_syscalls": 1,
    "duplicate_received": 1,
    "unique_bytes": 4096
  }
}
```

这对应验证了：

- 成功时服务端实际 peer 端口变为新端口，且新端口已验证；
- 全丢包时 relay 丢弃试切报文，超时后服务端实际 peer 端口恢复为旧端口；
- 两种场景所有唯一字节均收齐，4 段对应 4 次首次写入；
- 显式重发同一段时第二次被识别为重复，落盘写次数仍为 1。

一次实际 E2E 的票据部分摘要如下（ID 每次随机）：

```json
{
  "ticket_resumption": {
    "parallel_results": ["full", "resumption"],
    "reuse_result": "full",
    "restarts": [
      {"mode": "http", "detail": "receiver QUIC listener restarted in-process"},
      {"mode": "http", "detail": "receiver QUIC listener restarted in-process"}
    ],
    "server_ticket_status": "used",
    "resumed_handshakes": 1,
    "unknown_ticket_result": "full",
    "expired_ticket_result": "full"
  }
}
```

票据演练对应验证了：

- 并行两次用票：服务端恰好一次 `session_resumed=true`，另一次在同一连接尝试内
  回退完整握手，无握手失败；
- 两次重启（本地为进程内 listener 重启，另用 SIGKILL 验证过进程级重启）后，
  已消费票据再次出示仍是完整握手；
- 服务端 `/handshakes` 中恢复握手恰好 1 次，票据登记最终状态为 `used`；
- 未知票据与过期票据都不会恢复，也不会失败，而是完整握手。

## 已知限制 / 未完成部分

- 编写和验证此仓库的沙箱中没有 Docker daemon，因此没有实际执行
  `docker compose up --build`，也无法在本沙箱实测通过 Docker socket 重启容器；
  Compose 配置已做 YAML 解析与字段核对，重启逻辑的等价路径用进程内
  `/quic/restart` 和真实进程 SIGKILL/重启两种方式覆盖。首次在有 Docker 的机器
  上运行时，请确认 web 容器对 `/var/run/docker.sock` 有访问权限（默认
  `RECEIVER_RESTART_MODE=auto`，socket 不可用时自动回退到进程内重启）。
- 这是单机演练工具，relay 控制面当前按“一次一笔演练”设计；页面会在演练结束前
  禁用开始按钮。未把 relay 改造成多演练并发的 egress/NAT 表。
- 票据演练默认直连接收端 QUIC 端口而不走 relay，因为 relay 的单 client_addr
  映射在接收端重启后失效；如需经 relay 路径验证需自行设置
  `TICKET_QUIC_HOST/PORT`，并在重启后重新触发 relay 学习客户端地址。
- 使用自签证书并在客户端关闭证书校验，仅适用于隔离的本地 Compose 网络，不是
  生产安全配置。
- 票据“一次性”是本演练在应用登记层强制的语义（首次有效出示即消费并落盘）；
  它依赖 aioquic 的 fetcher 回调，未改造 TLS 栈本身。
- 丢包支持 `0..1` 随机概率和一键 100% 丢弃；没有实现延迟、乱序、带宽限制或
  可复现丢包种子。
- 没有集成真实浏览器自动化/截图；前端逻辑通过语法检查和 API 级 E2E 间接验证。
- 为了可观测性依赖了 aioquic 1.2.0 的私有字段（换网观察者用 `_network_paths`，
  票据演练用连接级 `_session_ticket_fetcher` 与 `tls.session_resumed`）；升级
  aioquic 版本时需要重新核对这些观察者。
