# Tsubasa 节点管理面板（313 拟态型）

版本标记：`313.05-panel.3`（面板启动日志可见）。

模仿 mio-panel 的管理方式，管理多节点 [tsubasa](https://github.com/AFK-in-RL/tsubasa) 服务。**全部节点为 slugger 313.05 拟态型**（Wire Protocol v2），不保留旧 300.07（Wire v1）型：

- **每节点独立**：独立端口块、独立随机密码、独立 tun 网段 `10.10.<序号>.0/24`（序号持久化单调递增，删节点不立即重用）、独立 slugger 进程。
- **端口块**：每节点占连续 33 个端口——主端口 `P`（UDP+TCP 同号）、跳跃段 `P..P+31`（313 服务端原生 `-listen` 端口段，不挂 nft 转发）、Fake-TCP 端口 `P+32`。新建节点在 30000–40000 内自动找连续 33 端口空闲块（同时查 TCP+UDP 占用且不与已有节点块冲突），也可手动指定主端口（同样按整块校验，`P+32` 须 ≤ 65535）。
- **服务端配置**：`mode="server"`、`listen=":P-P+31"`、`tcp-listen=":P"`、`faketcp-listen=":P+32"`、`gateway/multi/streams/fec` 全开、`look="quic"`、`look-site="www.cloudflare.com:443"`、`firewall=false`（313 内置 nftables 规则与面板自有 iptables 计数/FORWARD 规则二选一，面板统一管防火墙）、`v=true` verbose 日志。密码经环境变量 `TSUBASA_PASSWORD` 传入，不进配置文件、不进日志、不出现在 `ps`。
- **流量与限制**：iptables 计数（入+出，覆盖跳跃段 UDP、主端口 TCP、Fake-TCP TCP）每 30 秒采样累加，记录最近活跃；配额/到期自动停用，崩溃自动拉起；进程满 40 小时且 10 分钟无流量自动滚动重启，满 72 小时无条件重启（防约 2 天卡死）。删节点时清理全部计数与 FORWARD 规则（含旧版单端口规则）。INPUT/OUTPUT 计数规则与面板端口规则均为纯协议+端口 ACCEPT、不带 comment，可与 VpsCT 被控端同机共存（带 comment 的入站规则会触发其 `ingress_policy_unsupported`）；升级到 panel.3 后节点下次启动会自动删掉旧版带注释计数规则并换成纯规则，FORWARD 规则仍带 `tsubasa-panel` 注释。
- **网关转发**：每节点网段的 FORWARD 放行规则插到链首（OCI Ubuntu 的 FORWARD 首条是默认 REJECT，追加的规则永不命中）。
- **界面**：登录、节点表格（状态/主端口/跳跃段/Fake-TCP 端口/网段/流量/配额/到期/最近活跃）、新建、启停、删除、配额/到期编辑、批量启用/禁用/重置流量/删除、复制单条链接与全部链接、搜索。
- **REST API**：独立 Bearer `api_token`（首次运行生成，写入 `/etc/tsubasa-panel/panel-admin.txt`），节点增删改查、取链接、清理过期节点。节点对象含 `port`、`hop_start`、`hop_end`、`hop_range`、`faketcp_port`、`look`、`look_site`。

客户端链接格式（与 slugger 安装脚本同款，另带 313 `-link` 输出的 `ip` 参数定隧道地址）：

```
tsubasa://<password>@<host>:P?look=quic&sni=www.cloudflare.com&hello=browser&hop=P-P+31&faketcp=P+32&ip=10.10.<序号>.0%2F24#<name>
```

客户端须为 **slugger v3.3.2 或官方 313**；自研 v300.07 核心客户端连不了 313 节点。

## 从旧版升级（迁移）

面板启动时自动迁移旧 state 节点：主端口/密码/网段尽量保留，`P..P+32` 与其他节点或系统监听冲突时给该节点重新分配整块并在面板日志明说。**旧链接全部失效**（协议已换），升级后在面板复制新链接重新导入客户端。回滚用旧面板包 + 旧 state 备份（部署前自行备份 `/usr/local/bin/tsubasa-panel` 与 `/etc/tsubasa-panel`）。

## 部署

```bash
git clone <仓库地址> tsubasa-panel
cd tsubasa-panel
sudo DOMAIN=ooo.example.com bash install.sh
```

install.sh 会：

1. 准备 slugger 313.05 二进制到隔离路径 `/usr/local/bin/tsubasa-tun-slugger`（`SLUGGER_BIN` 可改），**绝不覆盖** `/usr/local/bin/tsubasa-tun`。本包带 amd64 与 arm64 两份预编译 slugger（上游锁定 commit `14fe23b6c97e052e3ea99b532b4bebc17daf7b01` + yamabiko 313.05 补丁、go1.27.5 交叉编译），首次安装无需在服务器上编译 slugger。顺序是：已有合规二进制直接用 → 包内预编译 `tsubasa-tun-slugger-linux-<arch>` 先按 `SHA256SUMS` 校验哈希、再校验版本后安装 → 都没有或校验不符则**大声报错退出且不动现有面板**。`FORCE_TUN=1` 可强制用包内预编译重装（旧二进制留带时间戳备份）。
2. 安装面板二进制（包内 `tsubasa-panel-linux-amd64` / `-arm64`，或本机有 Go 时现场编译）。
3. 查找 TLS 证书（`/root/cert/fullchain.cer` + `/root/cert/<域名>.key` 等 acme.sh 实际布局），用 openssl 校验 SAN 覆盖 `DOMAIN`；覆盖才启用 HTTPS，不覆盖或找不到会**明确警告并以明文 HTTP 运行**，结尾打印真实协议的面板地址。也可用 `CERT_FILE=`/`KEY_FILE=` 显式指定。
4. 注册 systemd 服务 `tsubasa-panel`（默认端口 `7444`，`PANEL_PORT` 可改，与 mio-panel 的 7443 不冲突，可同机共存），节点二进制路径以 `-tsubasa-bin` 传入（也可用环境变量 `TSUBASA_BIN` 覆盖面板默认值）。

首次运行生成的管理员密码与 `api_token` 在 `/etc/tsubasa-panel/panel-admin.txt`（0600）。
云安全组需放行：面板端口 TCP `7444`，节点端口段 `30000-40000` TCP+UDP。
面板需以 root 运行（TUN 网卡、iptables 计数与转发规则）。

## REST API

除 `GET /api/nodes` 同时兼容浏览器 Session Cookie 外，均使用 `Authorization: Bearer <api_token>`：

- `GET /api/nodes`：全部节点
- `POST /api/nodes`：创建（`name`、`port`（主端口，整块校验）、`quota`（字节）、`expire_at`（RFC3339 或 `YYYY-MM-DD`））
- `GET /api/nodes/{id}`：单个节点
- `GET /api/nodes/{id}/link`：`tsubasa://` 分享链接
- `PUT /api/nodes/{id}`：更新 `name`、`quota`、`expire_at`、`enabled`、`reset_traffic`
- `DELETE /api/nodes/expired`：清理已过期节点
- `DELETE /api/nodes/{id}`：删除节点

## 许可证

tsubasa 协议为 **PolyForm Noncommercial 1.0.0**：个人非商用免费，**商用（包括收费节点服务）需作者单独授权**。本面板仅供个人非商用管理自己的节点。包内 slugger 二进制为 313.05-yamabiko 构建（amd64/arm64 预编译，哈希见包内 `SHA256SUMS`），上游源码 https://github.com/AFK-in-RL/tsubasa （锁定 commit `14fe23b6c97e052e3ea99b532b4bebc17daf7b01` + yamabiko 补丁）。
