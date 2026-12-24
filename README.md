# AIOps Web Console

面向 Linux 服务端的受控中间件自动化部署与运维控制台。用户在浏览器中操作，后端通过 **JumpServer 443 Web Terminal / WebSocket** 受控链路连接授权目标主机，执行白名单化的部署计划、环境预检、中间件安装、配置模板应用、服务启停、只读巡检与操作审计。

> **核心定位与安全原则**
> - **零直连、零密码读取**：不直连目标机 SSH，不读取目标资产密码，不使用权限过大的 `super-connection-token`，仅使用当前用户授权的 `web_cli` 连接令牌。
> - **白名单受控执行**：不开放任意 Shell，所有动作均受白名单与 `deploy_confirmed` 门槛约束；多机变更串行/滚动执行，只读预检与巡检并发执行。
> - **多用户会话隔离**：生产基线采用 **Chrome 扩展一次性挑战同步**（`browser_extension_enabled: true`），Linux 服务端无需部署浏览器、无需固定 JumpServer AK/SK 或共享 Cookie。

---

## 目录

- [架构与执行链路](#架构与执行链路)
- [核心功能与支持矩阵](#核心功能与支持矩阵)
- [目录结构](#目录结构)
- [快速开始（本地开发与调试）](#快速开始本地开发与调试)
- [Linux 生产部署指南](#linux-生产部署指南)
- [Chrome 扩展配置与使用](#chrome-扩展配置与使用)
- [配置说明与镜像源覆盖](#配置说明与镜像源覆盖)
- [核心 API 一览](#核心-api-一览)
- [配置模板与安全边界](#配置模板与安全边界)
- [开发与测试](#开发与测试)
- [已知限制与安全注意事项](#已知限制与安全注意事项)

---

## 架构与执行链路

```mermaid
flowchart LR
    U["运维人员桌面 Chrome\n(已登录 JumpServer + 同步扩展)"]
    N["Nginx HTTPS 反向代理\n(TLS 终止 / 443)"]
    S["AIOps Web Console (Go)\n127.0.0.1:18081"]
    J["JumpServer 443\n(资产查询 + Web Terminal WS)"]
    T["授权目标 Linux 节点\n(受控白名单动作)"]

    U -->|"HTTPS + X-AIOPS-Token\n一次性挑战同步会话 Cookie"| N
    N -->|"Loopback HTTP"| S
    S -->|"当前用户 Session 校验\n精确资产匹配 + web_cli Token"| J
    J -->|"WebSocket /koko/ws/terminal/"| T
```

1. **认证与同步**：用户在桌面 Chrome 完成 JumpServer 密码/扫码/MFA 登录，Chrome 扩展通过 5 分钟有效、不可重放的一次性挑战将 `sessionid`/`csrftoken` 上传至固定 HTTPS 控制台（仅存 Go 进程内存，8 小时有效）。
2. **精确资产匹配**：后端使用当前用户会话查询 JumpServer 资产，仅接受 `asset.address` 精确匹配；多账号场景需显式指定授权账号，认证失败绝不回退共享凭据。
3. **受控执行与审计**：为每台目标机申请当前用户 `web_cli` 连接令牌，通过 JumpServer `/koko/ws/terminal/?token=<id>` 执行受控脚本，实时通过 SSE 推送阶段与日志，并将脱敏审计流水落盘至 `data/audit.jsonl`（权限 `0600`）。

---

## 核心功能与支持矩阵

### 支持的中间件与动作矩阵

| 中间件 / 能力 | 计划 (`*_plan`) | 预检 (`*_preflight`) | 受控部署 (`*_deploy`) | 配置应用 (`*_config_apply`) | 启停 / 巡检 | 模板管理 |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Nginx / Tengine 3.1.0** | — | `nginx_preflight` | `nginx_install_only` | `nginx_config_apply` | `config_test` / `start` / `stop` / `reload` / `status` | 支持 |
| **ZooKeeper 3.9.7** | `zk_plan` | `cluster_preflight` | `zk_deploy` | `zk_config_apply` | `zk_status` / `zk_inspect` 等 | 支持 |
| **Kafka 3.9.2 (ZK 模式)** | `kafka_plan` | `kafka_preflight` | `kafka_deploy` | `kafka_config_apply` | `status` / `inspect` / `start` / `stop` / `restart` | 支持 |
| **Nacos 3.0.2** | `nacos_plan` | `cluster_preflight` | `nacos_deploy` | `nacos_config_apply` | 状态与巡检 | 支持 |
| **Elasticsearch 8.2.3** | `elk_plan` | `cluster_preflight` | `es_deploy` | `es_config_apply` | 状态与巡检 | 支持 |
| **Kibana 8.2.3** | `elk_plan` | `cluster_preflight` | `kibana_deploy` | `kibana_config_apply` | 状态与巡检 | 支持 |
| **Logstash 8.2.3** | `logstash_plan` | `cluster_preflight` | `logstash_deploy` | `logstash_config_apply` | 状态与巡检 | 支持 |
| **Redis 6.2.7（源码编译）** | `redis_plan` | `cluster_preflight` | `redis_deploy` | `redis_config_apply` | 状态与巡检 | 支持 |
| **Consul 1.22.7** | `consul_plan` | `cluster_preflight` | `consul_deploy` | `consul_config_apply` | `start` / `stop` / `restart` / `status` / `inspect` + 业务端口批量注册 | 支持 |
| **VictoriaMetrics 监控栈** | `victoriametrics_plan` | `cluster_preflight` | `victoriametrics_deploy` | `victoriametrics_config_apply` | `status` / `inspect` / `test_alert` / `test_consul` / `test_port_alert` | 支持 |

> - **Kafka 3.9.2（ZooKeeper 模式）**：与三节点 ZooKeeper 同机部署，按输入顺序分配 `broker.id`，内置本控制台归属保护（非本控制台安装的 Kafka 一律拒绝覆盖或启停），已纳入 Consul TCP `9092` 批量注册。详见 [docs/kafka-cluster-deployment.md](docs/kafka-cluster-deployment.md)。
> - **VictoriaMetrics 监控栈**：集成 VictoriaMetrics v1.146.0、vmagent、vmalert、blackbox_exporter 0.28.0 与 Alertmanager 0.33.1，支持 Consul 服务发现（`blackbox_tcp` 标签）及企业微信机器人 Webhook 告警。

### 平台通用能力

- **任务生命周期控制**：运行中可随时停止（终止目标机进程、标记当前节点已停止并跳过剩余节点）；部署失败或被停止后支持「仅重试失败与跳过节点」，保持原始节点顺序与集群拓扑。
- **实时流式日志与审计**：通过 `GET /api/tasks/{id}/events`（SSE，断线自动降级轮询）同步各节点阶段、stdout/stderr 与退出码；支持 `GET /api/tasks` 历史查询、自动清理过期/超量任务 JSON，以及 `GET /api/audit` 脱敏审计流水。
- **敏感参数零落盘**：Nacos MySQL 密码仅在当前内存任务中使用，不写入任务 JSON 或审计日志；企业微信 Webhook 仅在内存及目标机 `0600` 权限文件中生效，绝不通过 API 回显。
- **安装包复用**：部署包统一下载至目标机 `/usr/local`，已存在则直接复用；所有下载源均可通过 `package_urls` 覆盖为私有镜像或离线 HTTP 源。

---

## 目录结构

```text
.
├── cmd/
│   ├── aiops-web-console/       # Linux 主服务入口（解析 -config 并启动 HTTP 服务）
│   └── aiops-session-bridge/    # 独立本机会话桥接程序入口（可选）
├── internal/app/                # 核心业务逻辑、JumpServer 客户端、WebSocket/WebTerminal、中间件脚本、模板与 Go 单元测试
├── web/                         # 控制台单页前端（index.html + Node 测试，无构建依赖）
├── browser-extension/           # Chrome Manifest V3 扩展（安全同步 JumpServer Cookie 至指定 HTTPS 控制台）
├── deploy/                      # Linux systemd、环境变量、配置与 Nginx 反向代理示例
├── docs/                        # 设计文档、Kafka 集群部署说明与演示说明
├── tests/                       # 扩展与同源安全策略 Node 测试
└── go.mod                       # Go 模块声明（仅依赖 Go 1.19+ 标准库）
```

---

## 快速开始（本地开发与调试）

本项目后端零第三方依赖（仅使用 Go 1.19+ 标准库），前端为单页 HTML（无需 npm 打包）。

1. **准备配置文件**：复制示例配置为本地配置（`config.local.json` 已被 `.gitignore` 忽略，切勿提交真实凭据）：

   ```bash
   cp deploy/config.json.example config.local.json
   ```

2. **修改 `config.local.json`**，填写你的 `jumpserver_base_url`、`web_admin_token`（强随机值）以及 `package_urls`（如需自定义 JDK / ZooKeeper / Kafka 等镜像源）。

3. **启动服务**：

   ```bash
   go run ./cmd/aiops-web-console -config config.local.json
   ```

4. 默认监听 `http://127.0.0.1:18081`。生产环境请勿直接暴露 18081 端口，务必置于 HTTPS Nginx 反向代理之后。

---

## Linux 生产部署指南

### 1. 构建 Linux 二进制

在 Linux 机器或任意支持 Go 交叉编译的环境中构建：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/aiops-web-console ./cmd/aiops-web-console
```

### 2. 初始化目录与权限

```bash
sudo useradd --system --home-dir /opt/aiops-web-console --shell /usr/sbin/nologin aiops
sudo install -d -o root -g root -m 0755 /opt/aiops-web-console /opt/aiops-web-console/web
sudo install -d -o aiops -g aiops -m 0700 /var/lib/aiops-web-console
sudo install -d -o root -g aiops -m 0750 /etc/aiops-web-console

sudo install -o root -g root -m 0755 /tmp/aiops-web-console /opt/aiops-web-console/aiops-web-console
sudo install -o root -g root -m 0644 web/index.html /opt/aiops-web-console/web/index.html
sudo install -m 0600 deploy/aiops-web-console.env.example /etc/aiops-web-console/aiops-web-console.env
sudo install -o root -g aiops -m 0640 deploy/config.json.example /etc/aiops-web-console/config.json
```

编辑 `/etc/aiops-web-console/config.json` 与 `/etc/aiops-web-console/aiops-web-console.env`，替换所有 `change-me` 与示例地址。

### 3. 启动 systemd 服务

```bash
sudo install -m 0644 deploy/aiops-web-console.service /etc/systemd/system/aiops-web-console.service
sudo systemctl daemon-reload
sudo systemctl enable --now aiops-web-console
sudo systemctl status aiops-web-console --no-pager
```

### 4. 配置 HTTPS Nginx 反向代理

参考 `deploy/nginx.conf.example`（独立域名部署）或 `deploy/nginx-jumpserver-aiops.conf.example`（挂载至 JumpServer `/aiops/` 路径）：

- 仅对外开放 443，后端 Go 服务保持监听 `127.0.0.1:18081`。
- 模板默认 `access_log off`，避免在访问日志中记录 `Authorization`、`X-AIOPS-Token` 或敏感请求体。

---

## Chrome 扩展配置与使用

生产基线使用 `browser_extension_enabled: true`，用户端 Chrome 加载 `browser-extension/`：

1. 修改 [browser-extension/config.js](browser-extension/config.js) 中的 `CONSOLE_ORIGIN` 与 `JUMPSERVER_ORIGIN` 为你的实际 HTTPS 地址。
2. 同步更新 [browser-extension/manifest.json](browser-extension/manifest.json) 中的 `host_permissions` 与 `content_scripts[0].matches`，确保与部署地址**精确一致**（切勿放宽为任意站点通配符）。
3. 在 Chrome 打开 `chrome://extensions/`，开启「开发者模式」，点击「加载已解压的扩展程序」选择 `browser-extension/` 目录。
4. 使用流程：
   - 打开 `https://<你的控制台域名>/`，输入管理令牌；
   - 在浏览器标签页登录 JumpServer（支持扫码 / MFA）；
   - 在控制台点击「同步登录态」，确认右上角显示当前 JumpServer 用户名；
   - 输入目标服务器 IP 查询授权资产，按「计划 → 预检 → 确认部署」流程操作。

> 安全边界：扩展仅读取当前 JumpServer 的认证 Cookie，仅允许上传到清单中固定的控制台 Origin，不持久化 Cookie，也不向页面脚本暴露 Cookie。

---

## 配置说明与镜像源覆盖

### 核心配置项（`config.json`）

| 字段 | 说明 | 默认值 / 示例 |
| --- | --- | --- |
| `web_addr` | HTTP 监听地址（生产建议仅绑定 loopback） | `127.0.0.1:18081` |
| `web_admin_token` | 控制台管理令牌（也可用 `AIOPS_WEB_ADMIN_TOKEN` 覆盖；扩展/远程或非 loopback 监听必填） | `change-me` |
| `console_path` | 可选隐藏入口路径（也可用 `AIOPS_CONSOLE_PATH` 覆盖）；配置后访问 `/` 返回 `404`，防止漏扫探测登录页 | `/ops-console-change-me` |
| `allowed_cidrs` | 可选 Go 监听层来源 IP/CIDR 白名单（也可用 `AIOPS_ALLOWED_CIDRS` 覆盖） | `["127.0.0.1/32", "::1/128"]` |
| `data_dir` | 任务记录、模板与审计日志存储目录 | `/var/lib/aiops-web-console` |
| `jumpserver_base_url` | JumpServer HTTPS 根地址（禁止含路径/查询/userinfo） | `https://jumpserver.example.com` |
| `browser_extension_enabled` | 启用 Chrome 扩展多用户登录模式（与 `remote_login_enabled` 互斥） | `true` |
| `remote_login_enabled` | 启用服务端远程浏览器登录模式（与 `browser_extension_enabled` 互斥） | `false` |
| `remote_templates_writable` | 扩展/远程模式下是否允许编辑配置模板 | `false` |
| `package_urls` | 覆盖各中间件与 JDK 下载源（支持多个备用 URL） | 见下方说明 |

### 覆盖安装包下载源（`package_urls`）

`jdk8`、`jdk17`、`zookeeper`、`kafka` 的默认地址为占位域名 `https://packages.example.com/...`，实际部署前请在 `config.json` 中配置你自己的对象存储或内网 HTTP 镜像源：

```json
{
  "package_urls": {
    "jdk8": ["https://mirror.example.com/jdk-8u371-linux-x64.tar.gz"],
    "jdk17": ["https://mirror.example.com/jdk-17.0.21.1_linux-x64_bin.tar.gz"],
    "zookeeper": ["https://mirror.example.com/apache-zookeeper-3.9.7-bin.tar.gz"],
    "kafka": ["https://mirror.example.com/kafka_2.13-3.9.2.tgz"],
    "tengine": ["https://mirror.example.com/tengine-3.1.0.tar.gz"]
  }
}
```

> 所有中间件安装脚本均不依赖目标机 `yum` / `dnf` / `apt` 在线装包，便于在受控内网环境中运行。

---

## 核心 API 一览

所有业务接口均需在请求头携带 `X-AIOPS-Token`（禁止放入 URL）；扩展/远程模式下还需携带 `X-AIOPS-Session`。

| 分类 | 接口 | 说明 |
| --- | --- | --- |
| 登录与会话 | `GET /api/remote-login/mode` | 查询当前启用的登录模式 |
| 登录与会话 | `POST /api/jumpserver-login/bridge/sessions` | 创建扩展一次性同步挑战 |
| 登录与会话 | `GET / DELETE /api/remote-login/session` | 查看当前已认证身份 / 退出会话 |
| 资产与动作 | `GET /api/actions` | 获取白名单动作定义 |
| 资产与动作 | `POST /api/assets/lookup` | 按 IP 精确查询当前用户授权资产与账号 |
| 任务执行 | `POST /api/tasks` | 提交计划、预检、部署或配置应用任务（变更类需 `deploy_confirmed: true`） |
| 任务执行 | `GET /api/tasks` / `GET /api/tasks/{id}` | 查询任务历史与单任务详情 |
| 任务执行 | `GET /api/tasks/{id}/events` | SSE 实时事件流（阶段、进度、日志） |
| 任务执行 | `POST /api/tasks/{id}/stop` / `retry` | 停止运行中任务 / 仅重试失败与跳过节点 |
| 模板管理 | `GET / PUT / POST /api/templates/{middleware}/{name}` | 查看、编辑、恢复上一版或默认模板 |
| 审计与 Consul | `GET /api/audit` | 查询脱敏操作审计流水（`data/audit.jsonl`） |
| 审计与 Consul | `POST /api/consul/registrations` | 批量注册业务端口到 Consul（带 `blackbox_tcp` 标签） |

---

## 配置模板与安全边界

- 模板保存在 `data/templates/<middleware>/<template>.tmpl`，每次修改自动备份上一版本 `<template>.previous.tmpl`，支持一键恢复上一版或默认模板。
- 保存模板时强制校验大小、允许/必需占位符以及 systemd 锁定字段（`User`、`Group`、`ExecStart`、`ExecStop` 不可被篡改）。
- 模板在后端完成占位符渲染后，通过 Base64 传输至目标机并写入临时文件，再原子替换目标配置；配置应用流程自带原配置备份、配置校验、`systemd-analyze` 检查及失败自动回滚。
- 模板校验会主动拒绝写入明文 JumpServer Secret、Cookie、管理令牌、Bearer Token 及硬编码数据库密码。
- **默认值差异提示**：部署动作（`*_deploy`）默认不启动服务（需显式传 `start_service: true`）；配置应用动作（`*_config_apply`）未传 `start_service` 时默认启动或重启服务（传 `false` 可仅下发并校验配置）。

---

## 开发与测试

### Go 单元测试（Linux 原生环境）

Go 测试依赖 Linux 原生 `bash`（用于 `bash -n` 语法校验）、`/proc`、`setsid` 与 POSIX 权限语义：

```bash
go test -count=1 ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/aiops-web-console ./cmd/aiops-web-console
```

### 前端与浏览器扩展测试（Node.js 18+ `node:test`）

```bash
node --test \
  tests/browser-origin.test.cjs \
  browser-extension/content.test.mjs \
  browser-extension/policy.test.mjs \
  web/extension_request_id.test.mjs \
  web/failure_logs.test.mjs \
  web/kafka.test.mjs \
  web/task_controls.test.mjs \
  web/frontend_features.test.mjs
```

---

## 安全加固与防漏扫指南

针对外网/内网漏洞扫描器探测登录地址、HTTP 头缺失、弱 TLS 套件与暴力破解，项目内置并推荐多层纵深防护：

1. **隐藏登录入口路径（防漏扫发现登录页）**：
   - 在 `config.json` 中配置非可预测的 `console_path`（如 `/ops-console-<随机串>`）或环境变量 `AIOPS_CONSOLE_PATH`；启用后根路径 `/` 及常见 `/login`、`/admin` 均返回 `404`，仅访问指定路径才返回控制台页面。
   - Nginx 模板 [deploy/nginx.conf.example](deploy/nginx.conf.example) 默认配置 `default_server` 返回 `444`（直接断开直连 IP 或未知 `Host` 扫描），并默认对 `/` 返回 `404`、屏蔽 `/.git` 等隐藏路径、提供 `/robots.txt`（`Disallow: /`）。
2. **网络层与反向代理访问控制**：
   - 在 Nginx 中仅放行办公网 / 堡垒机 / VPN 网段（`allow <CIDR>; deny all;`），必要时叠加 `auth_basic` 二次门禁；Go 服务端仅监听 `127.0.0.1:18081` 并可配置 `allowed_cidrs` 作为纵深防御。
   - 启用 `server_tokens off`、TLS 1.2/1.3 强加密套件、`ssl_session_tickets off` 与 `limit_req_zone` 接口限流。
3. **HTTP 安全响应头与防爆破**：
   - Go 服务端与 Nginx 均输出 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Permissions-Policy`、`Cross-Origin-Opener-Policy`、`Cross-Origin-Resource-Policy`、`X-Permitted-Cross-Domain-Policies: none`、`X-Robots-Tag: noindex, nofollow, noarchive`、`Strict-Transport-Security`（HTTPS）与 `Content-Security-Policy`。
   - 拒绝 `TRACE`、`TRACK`、`OPTIONS`、`PATCH` 等非常规 HTTP 方法（返回 `405`）。
   - `X-AIOPS-Token` 鉴权内置按源 IP 的失败计数限流（60 秒内连续失败 15 次返回 `429 Too Many Requests`）。
   - 服务端使用显式 `http.Server` 超时与请求头大小限制（`ReadHeaderTimeout: 10s`、`IdleTimeout: 60s`、`MaxHeaderBytes: 64 KiB`），防范 Slowloris 慢速连接攻击。

---

## 已知限制与安全注意事项

- 任务状态以本地 JSON 文件持久化（自动清理超期/超量已完成记录），脱敏审计流水以 JSONL 落盘于 `data/audit.jsonl`，未引入外部数据库。
- 控制台入口使用管理令牌鉴权，资产与操作权限由 JumpServer 当前用户决定，尚未引入独立的多级审批流。
- Kafka（PLAINTEXT 9092）、Redis（无密码 6379）、Consul（未启用 ACL 8500）、Elasticsearch（关闭 xpack 安全认证）与 VictoriaMetrics（8428）均面向**受控内网**场景设计，务必通过安全组或防火墙严格限制网络访问范围。
- 历史架构与演示说明可参考 [docs/design.md](docs/design.md)、[docs/kafka-cluster-deployment.md](docs/kafka-cluster-deployment.md) 与 [docs/leader-demo.md](docs/leader-demo.md)。
