# Kafka 集群部署说明（ZooKeeper 模式）

> 文档依据：`internal/app/kafka.go`、`internal/app/server.go`、`web/index.html`

## 1. 概述与版本约束

| 项目 | 说明 |
| --- | --- |
| Kafka 版本与模式 | 3.9.2，ZooKeeper 模式（最后一个支持 ZooKeeper 的版本系列） |
| 控制台动作 | `kafka_plan`、`kafka_preflight`、`kafka_deploy`、`kafka_config_apply`、`kafka_status`、`kafka_inspect`、`kafka_start`、`kafka_stop`、`kafka_restart` |
| 下载源 | 默认占位地址 `https://packages.example.com/kafka_2.13-3.9.2.tgz`，生产环境请通过 `package_urls.kafka` 配置自有镜像源 |
| Consul 注册 | 已纳入 Consul 批量端口注册清单（TCP `9092`） |

> 注意：Kafka 4.0 及以上已移除 ZooKeeper 模式，`kafka_2.13-4.x.tgz` 不能用于本方案。

## 2. 前置条件

1. **已部署并验收一套三节点 ZooKeeper 集群**，三台节点运行同一套集群。
2. Kafka 与该 ZooKeeper **同机部署**：Kafka 安装到这三台服务器上。
3. 三台服务器在 JumpServer 中有精确匹配的资产，当前账号对其有授权。
4. 每台节点满足：
   - root 权限
   - Java 17 及以上（已有则复用，没有则通过 `package_urls.jdk17` 安装 JDK 17）
   - 已有命令：`curl tar gzip timeout systemctl install base64 readlink sed flock ss`
   - TCP `9092` 未被占用
   - 不存在非本控制台安装的 `/usr/local/kafka`、`/etc/systemd/system/kafka.service`、`/data/kafka`、`/data/kafka-logs`
   - 三台节点的 TCP `2181` 可达
5. 节点间网络放行：`9092`（Broker）、`2181`（ZooKeeper）、`2888/3888`（ZooKeeper 集群内部）。

## 3. 部署步骤

### 步骤 1：预检

控制台 → 选择机器 → 按固定顺序输入三台服务器 → 选择中间件「发布系统 Kafka」→ **Kafka 预检**。

预检为只读操作，不安装、不启动、不修改文件。全部通过后再继续。

> 预检只验证 TCP 2181 可达，**不能证明 ZooKeeper 已形成法定人数或三台属于同一集群**。需先用 ZooKeeper 自身状态确认。

### 步骤 2：生成部署计划

点击 **生成部署计划**，核对输出中的：

- ZooKeeper 连接串：三台节点的 `IP:2181`
- Broker 端口：9092
- 数据目录：`/data/kafka-logs`
- 复制因子 3，最小 ISR 2
- 是否部署后启动

### 步骤 3：部署

点击 **部署 Kafka**，确认弹窗会列出三台 ZooKeeper 地址。确认后逐台执行：

| 项目 | 值 |
| --- | --- |
| `broker.id` | 按输入顺序分配 1、2、3 |
| 监听 | `PLAINTEXT://<本机IP>:9092` |
| 安装目录 | `/usr/local/kafka` |
| 配置文件 | `/usr/local/kafka/config/server.properties`（已注册为控制台模板） |
| 数据目录 | `/data/kafka-logs` |
| 日志目录 | `/data/kafka/logs` |
| 运行用户 | `root` |
| Java 环境 | `/etc/sysconfig/aiops-kafka-java` |
| 服务 | `kafka.service`（已注册为控制台模板） |

默认分区 3，日志保留 168 小时。

## 4. 关键约束

- **输入顺序决定 `broker.id`**，重复部署或排障时必须保持一致。
- **本控制台归属保护**：目标机已有 `kafka.service`、安装目录或数据目录时，脚本先判断归属。属于本控制台（存在安装标记或 unit 启动命令符合本控制台约定）则保留现有文件和数据，跳过下载安装，只确认服务在运行、Broker 可响应；不属于本控制台则直接拒绝覆盖或启停。
- **幂等重复部署**：集群中部分节点已安装时，再次选择全部三台节点部署即可，已安装节点不会被重装。
- **停止与重试**：任务运行中可在审计面板点击「停止任务」；部署失败或被停止后可点击「重试失败节点」，只重跑失败和跳过的节点，并保持原始节点顺序与 ZooKeeper 连接串。
- **网络安全**：`PLAINTEXT` 无认证加密，仅限受控内网，不得暴露到公网。
- **集群验收**：单台启动成功只代表本机 Broker 响应，集群健康需按下方清单验收。

## 5. 验收清单

```bash
# 每台节点：服务与端口
systemctl is-active kafka
ss -lntp | grep -E ':(9092|2181)\s'

# 任一节点：三台 Broker 全部注册
/usr/local/kafka/bin/kafka-broker-api-versions.sh --bootstrap-server <IP1>:9092,<IP2>:9092,<IP3>:9092
/usr/local/kafka/bin/kafka-cluster.sh cluster-id --bootstrap-server <IP1>:9092

# 内部主题复制因子为 3
/usr/local/kafka/bin/kafka-topics.sh --bootstrap-server <IP1>:9092 --describe --topic __consumer_offsets
```

预期：三个 Broker 均在线；`__consumer_offsets` 的 `ReplicationFactor` 为 3，各分区 ISR 为 3。

## 6. 常见问题

| 现象 | 原因与处理 |
| --- | --- |
| 预检报 `ZooKeeper TCP x.x.x.x:2181 is unreachable` | 该节点 ZooKeeper 未启动或网络不通，先修复 ZooKeeper |
| 部署报 `existing Kafka installation or data at ...; it was not installed by this console` | 目标机上的 Kafka 不是本控制台装的，确认来源后再决定是否人工接管 |
| 部署报 `TCP 9092 is already in use` | 端口被占用，排查占用进程 |
| 部署报 `Kafka archive does not contain the expected 3.9.2 server jar` | 下载源文件不是预期的 3.9.2 包，核对镜像源地址与文件完整性 |
| 启动后 `Kafka broker did not become ready` | 查看任务页「错误输出」及 `journalctl -u kafka -n 80`，常见为 ZooKeeper 连接或 Java 版本问题 |

## 7. 配置自定义下载源

在 `/etc/aiops-web-console/config.json` 中配置 `package_urls` 后重启 `aiops-web-console`：

```json
{
  "package_urls": {
    "kafka": ["https://your-mirror.example.com/kafka_2.13-3.9.2.tgz"],
    "jdk17": ["https://your-mirror.example.com/jdk-17.0.21.1_linux-x64_bin.tar.gz"]
  }
}
```
