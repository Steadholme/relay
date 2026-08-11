# AI Control Plane：NewAPI + CLIProxyAPI 集成

Relay 已从自研 Rust AI gateway 切换为固定版本、可审计的 NewAPI control plane，并将
CLIProxyAPI（CPA）作为仅内网可达的订阅协议转换 provider。旧实现仍保留在 Git 历史中，
不再进入构建产物。

浏览器只接受 Sluice SSO：Sluice 已登录用户访问 `ai.w33d.xyz` 后，SPA 自动调用
`POST /api/user/auth/sluice`，NewAPI 验证 `X-Auth-*` HMAC、按稳定 subject 做 JIT 用户映射，
不显示或接受 NewAPI 自带登录、注册、OAuth、Passkey 或 dashboard PAT。`/v1/*` 继续使用
NewAPI relay token，供 SDK、CLI 与内部服务调用。

源码固定信息见 [UPSTREAMS.md](UPSTREAMS.md)。部署编排位于 `../deploy/docker-compose.yml`。

## 构建

```bash
docker build -t steadholme/newapi:dev .
docker build -f Dockerfile.cpa -t steadholme/cpa:dev .
docker build -f Dockerfile.cpa-sidecar -t steadholme/cpa-sidecar:dev .
```

## 必需配置

- `NEWAPI_DATABASE_URL`：独立 PostgreSQL 数据库，不能直接复用旧 Relay schema。
- `NEWAPI_SESSION_SECRET`、`NEWAPI_CRYPTO_SECRET`：稳定强随机值。
- `GATEWAY_HMAC_KEY`：与 Sluice 相同的 identity HMAC key。
- `CPA_API_KEY`：NewAPI 到 CPA 的内部认证 key。
- `CPA_MODELS`：CPA 在 NewAPI 中公开的模型清单；仅启动管理面时可暂不配置，完成
  provider enrollment 后与 `CPA_BASE_URL` 一起启用数据面。
- `ANTIGRAVITY_OAUTH_CLIENT_ID`、`ANTIGRAVITY_OAUTH_CLIENT_SECRET`：Google Antigravity
  installed-app OAuth 凭证。两者必须通过运行环境注入，源码和镜像不提供默认值；缺少任一值时
  Antigravity authorization、token exchange 与 refresh 均 fail closed，其他 provider 不受影响。
- `RELAY_SERVICE_KEYS`：现有内部消费者 key，格式为 `name=key,...`。

CPA 的 OAuth 资料从只读 `/bootstrap` 首次复制到 `/var/lib/cpa/auth`，随后只在命名卷中
刷新。独立管理台由 `cpa.w33d.xyz` 通过 WireGuard、Sluice SSO 和精确的
`cpa.console.enter` 企业权限门禁访问；
浏览器只连接管理 sidecar，CPA management secret 由 sidecar 代持并注入。管理面板固定在镜像中、
禁止运行时更新或缺失时联网下载。首期只开放 OAuth 和脱敏后的 auth-file 管理；完整配置、
provider API key、auth-file 下载、任意 metadata fields 写入、全量删除捷径、插件和任意
`api-call` 均在 sidecar 默认拒绝，API key 类型凭证继续通过离线 bootstrap 配置。sidecar 在监听前
离线核对 plaintext/bcrypt 配对，避免错配触发 CPA 的管理 IP 封禁。请求重试和详细 request log
继续关闭。

生产 `routes` 表非空时不会重放 `routes.seed.json`。首次启用 CPA 控制台前，必须在
`cpa-console` healthy 后幂等执行 `integration/cpa-route.sql`；等待 Sluice 最多 20 秒热重载，
再同时验证公网入口返回 clean `404`、WireGuard 入口进入 SSO，并确认未授权用户被拒绝。
回滚时先删除 live `cpa-root`，确认入口关闭后再停止 `cpa-console` 和 `cpa`。

## 旧数据迁移

先启动一次 NewAPI 完成独立数据库初始化，再备份两个数据库并停止旧 Relay 写入。迁移工具
默认只做 `dry-run`，不会写入目标库：

```bash
docker run --rm --network steadholme \
  -e LEGACY_RELAY_DATABASE_URL \
  -e NEWAPI_DATABASE_URL \
  --entrypoint /steadholme-migrate \
  steadholme/newapi:dev
```

核对聚合计数后，在同一份稳定源数据上追加 `--apply`。命令可重复执行且不会重复导入；
如果两个 DSN 实际指向同一数据库会直接拒绝。迁移保留 Sluice owner、token hash、吊销／到期／
额度和历史 usage，但不会复制 prompt、明文 token 或旧 channel。旧 channel 由 CPA 与独立
embedding channel 的声明式配置替代。完整语义见
`upstream/new-api/cmd/steadholme-migrate/README.md`。
