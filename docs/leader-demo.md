# 领导演示说明

## 演示定位

当前系统不是完整 AIOps 平台，而是“裸金属中间件自动化部署 + JumpServer 受控执行”的 MVP。

核心价值：

- 运维人员在本机 Web Console 选择目标机器和部署模块。
- 目标机器来自 JumpServer 精确资产匹配。
- 执行链路固定为本机 -> JumpServer -> 目标机器。
- 部署前先生成计划，再做基础预检，最后人工确认执行。
- 部署动作只允许白名单命令，不允许任意 shell。

## 演示启动

```bash
./aiops-web-console -config /etc/aiops-web-console/config.json
```

访问：

```text
https://<控制台域名>/
```

如使用本机调试端口，以启动日志中的监听地址为准。

## 推荐演示流程

1. 打开控制台首页。
2. 展示左侧导航和顶部链路：本机 -> JumpServer -> 目标机器。
3. 点击“打开登录”，说明需要通过 JumpServer Web 登录态执行。
4. 点击“同步登录态”，展示 JumpServer 已认证状态。
5. 输入目标 IP，点击“查资产”，说明只做精确匹配，不模糊匹配。
6. 切换到 Zookeeper、Nacos、ELK。
7. 点击“生成部署计划”，说明此动作不会连接目标机器执行 shell。
8. 点击“集群基础预检”，说明此动作只读取系统环境、端口和工具路径。
9. 展示部署按钮前的确认弹窗，说明后端仍要求 `deploy_confirmed=true`，前端弹窗不是唯一安全边界。
10. 展示任务输出区域，说明每台机器会独立记录 stdout、stderr、退出码和状态。

## 可以明确汇报的进度

- JumpServer 资产查询已接入。
- JumpServer Web Terminal 443 执行链路已打通。
- Nginx/Tengine 安装和预检已完成验证。
- Zookeeper、Nacos、ELK 已具备计划、预检和部署入口。
- 部署前确认清单和确认模板已整理。
- Nacos MySQL 密码不会写入任务文件或任务查询 API。
- 前端已重构为现代化部署工作台。

## 不能夸大的内容

- 不能说 Zookeeper、Nacos、ELK 已在生产目标机器部署完成。
- 不能说这是完整 AIOps 平台。
- 不能说已经具备完整审批流、审计库、任务取消、并发调度和回滚闭环。
- 不能说 JumpServer 配置已自动管理。本项目不会修改生产 JumpServer 配置。

## 下一步需要领导或用户确认

- Zookeeper、Nacos、ELK 的目标 IP。
- Nacos MySQL 地址、库名、账号，以及初始化表是否已导入。
- ES 是否接受关闭 xpack 安全认证。
- 是否允许部署后自动启动服务。
- 目标机器是否允许公网下载，或需要内网离线包。
- 防火墙端口是否已放通。
