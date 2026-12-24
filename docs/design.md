# AIOps Web Console Design

## Scope

第一版只支持 Nginx/Tengine 部署控制台。当前目标链路为 `本机 -> JumpServer 443 Web Terminal/WebSocket -> 目标机器`。控制台不读取目标资产密码，不直连目标机器，也不依赖固定 Ansible 执行点。

## Workflow

1. 用户输入一个或多个目标 IP。
2. 后端调用 JumpServer API 查询资产，并只接受 `asset.address` 精确匹配。
3. 单机模式允许用户选择 JumpServer 资产和资产账号；多机模式自动选择精确匹配资产和 root 账号。
4. 用户在页面点击“打开登录”，后端启动本机 Chrome/Edge 独立调试会话并打开 JumpServer 登录页。
5. 用户在该浏览器窗口完成扫码或 MFA。
6. 用户点击“同步登录态”，后端通过 Chrome DevTools 只读取 `jumpserver.example.com` 的 cookie，并写入内存中的 Web Terminal executor。
7. 后端确认当前存在有效 JumpServer Web session。没有 Web session 时停止，不创建连接令牌。
8. 后端为每台目标机器创建当前用户 `web_cli` 连接令牌。
9. 后端通过 JumpServer 443 Web Terminal/WebSocket 接入目标终端。
10. JumpServer v3.10.10 使用 `/koko/ws/terminal/?token=<connection_token_id>`，不能使用 `/koko/ws/token/`。
11. 后端顺序执行白名单动作。
12. 页面展示任务状态、每台目标机器的日志、退出码和错误。

## Whitelisted Actions

- `nginx_preflight`
- `nginx_install_only`
- `nginx_config_test`
- `nginx_start`
- `nginx_stop`
- `nginx_reload`
- `nginx_status`

第一版不允许任意 shell、任意 playbook 路径或修改 JumpServer 资产。
部署任务必须绑定 JumpServer 资产和账号，不再默认使用固定目标机密码。
连接令牌只使用 `/api/v1/authentication/connection-token/`。禁止使用 `/api/v1/authentication/super-connection-token/` 作为自动化执行入口。

## Runtime Paths

- Web console: `aiops-automation-deploy/aiops-web-console`
- Target execution path: local web console calls target through JumpServer 443 Web Terminal/WebSocket
- Local task records: `data/tasks/<task_id>.json`

## Configuration

通过环境变量配置：

- `AIOPS_WEB_ADDR`
- `JUMPSERVER_BASE_URL`
- `JUMPSERVER_KEY_ID`
- `JUMPSERVER_SECRET`
- `JUMPSERVER_ORG_ID`
- `JUMPSERVER_WEB_COOKIE`
- `JUMPSERVER_WEB_USER`
- `JUMPSERVER_WEB_PASSWORD`

页面登录助手默认使用本机 Chrome/Edge 的独立 profile 目录 `data/jumpserver-login-browser`，只把 cookie 同步到当前 Web Console 进程内存，不写入 `config.local.json`。

## Security

后端只执行固定动作映射。用户提交的 IP 会做格式校验和 JumpServer 精确资产匹配。JumpServer AK/SK、Web Cookie 和 Web 登录密码只应放在本机临时配置或环境变量中，不写入代码、文档、日志或示例配置。账号启用 MFA 时，用户名密码不能替代浏览器已完成 MFA 的 Web session。
