# 🚀 EasySingbox — sing-box 一键安装与管理面板

## 📦 快速安装

### 1. 默认极速安装（推荐）
指定端口并使用预设默认参数（如需同时开启 SS-2022 / Snell v6 可附带 `ss2022=端口`、`snell=端口`）：
```bash
curl -Ls -o install-singbox.sh https://raw.githubusercontent.com/showcode1024/easysingbox/main/install-singbox.sh && bash install-singbox.sh vless=41454 tuic=41454 -y
```

### 2. 仅安装核心与面板（按需在面板建节点）
```bash
curl -Ls -o install-singbox.sh https://raw.githubusercontent.com/showcode1024/easysingbox/main/install-singbox.sh && bash install-singbox.sh
```

## 📖 命令行参数详解

| 参数名称 | 示例值 | 说明 |
| :--- | :--- | :--- |
| `vless` | `vless=41454` | 指定 VLESS Reality 节点端口（`10000-65535`）。 |
| `tuic` | `tuic=41454` | 指定 TUIC v5 节点端口（`10000-65535`）。 |
| `ss2022` | `ss2022=41455` | 指定 Shadowsocks 2022（`2022-blake3-aes-128-gcm`，TCP+UDP，不可复用端口）节点端口（`10000-65535`）。 |
| `snell` | `snell=41456` | 指定 Snell v6（TCP，固定 `mode: default`，可与 TUIC UDP 复用端口）节点端口（`10000-65535`）。 |
| `-y` / `--yes` | `-y` | 静默使用预设默认密钥与 SNI，跳过交互提问。 |

> 重新安装会沿用有效的 `/etc/sing-box/sb.json`。已有文件校验失败时会停止，避免覆盖。首次安装时，使用 `-y` 的服务器会共用源码中的预设凭据。省略 `-y` 可随机生成凭据。

同时指定多个协议时，脚本会一次性校验并应用全部节点。端口冲突时，本批次不会添加任何节点。

在 `sb` 中，「添加节点」支持 `1) VLESS Reality`、`2) TUIC v5`、`3) SS-2022`、`4) Snell v6` 以及 `5) 端口转发`（默认 `tcp+udp`，仅本机管理，不进入中控和订阅，入站流量可在 `8) 流量统计` 查看），默认端口从 `41454` 起查并自动跳过已占用端口；添加代理节点统一使用 `sb.json` 默认密钥，`SS-2022` 默认拒绝 CN 源 IP。「修改节点」按选项逐项修改，可连续修改多项后输入 `0` 返回：`VLESS` 可改 `ShortID`、`TUIC v5` 可改 `Password`、`SS-2022` 可改服务端密钥、`Snell v6` 可改 `PSK`（均支持直接回车随机生成、手动输入覆盖、`0` 取消）。修改端口或切换直出与中转时，自动生成的标签会同步更新，手动改名后保留自定义名称。主备落地可输入序号、ID 或 `new` 新建。刷新展示地址时，填写域名或地区探测失败会保留原有地区。二级面板 `11) sing-box 管理` 新增 `8) BBR + fq`（打开查看状态并开启/关闭，支持多发行版与重启持久化；`卸载 sing-box` 为 `9)`）。

### 3. 更新面板与旧版保护

- `sb` → `11) sing-box 管理` → `6) 更新面板` 默认从滚动 Release `installer-latest` 下载 `install-singbox.sh` 和 `install-singbox.sh.sha256` 校验更新，改脚本无需重新编译 Go 二进制（`.github/workflows/publish-installer.yml` 在 `main` 变更脚本后自动发布）；升级过程仅在有新版 `singbox-plus-v*` Release 或现有二进制缺少必需命令时才下载更新 `singbox-plus`。自定义 `SCRIPT_URL` 时，仍需在该 URL 后加 `.sha256` 提供校验文件。
- 从旧版更新脚本首次切换时，可下载上方新版脚本，使用 `bash install-singbox.sh upgrade` 更新已有的 `sb.json` 部署。备份位于 `/etc/sing-box/backups/`，保留最近 3 份。
- 只有 `config.json` 或 Agent 配置而缺少 `sb.json` 时，脚本会备份并停止，避免覆盖已有配置。

---

## ✨ 架构与特性

全仓库采用**单一 Go 模块（`singbox-plus/`）**，编译产出两个纯静态 Linux 二进制（`CGO_ENABLED=0`，无动态链接依赖）：

1. **`singbox-plus`**（节点端辅助工具，**不含 SQLite**）：
   - `wrap`：不可变分片日志轮转（4 MiB × 保留 2 个历史分片）；
   - `stats` 默认输出原始 JSON，`stats --table` 按用户、入站、出站显示本次核心运行期间的流量。
   - `parse-landing`：落地分享链接（VLESS Reality / TUIC v5 / SOCKS5 / Shadowsocks）规范化解析；
   - `failover`：主备落地自动故障切换与回切；
   - `config`：`sb.json` 渲染、导出、`sing-box check` 校验、原子提交与 `.recovery` 回滚；
   - `state`：节点 / 落地 / 用户 / 分流域名 / Rule Set / 展示 IP 的强类型 CRUD 与中文表格输出；
   - `agent` 使用 Protocol v2，每 60 秒采样同步，使用 `report_id` 防双计，按天聚合域名和来源 IP。仅收到中控明确的 `401 auth_invalid` 时自动解绑并恢复单机管理。
2. **`center-panel`**（可选网页中控，纯 Go + `modernc.org/sqlite` + `//go:embed`）：
   - 单文件静态二进制，内置网页界面与 10 张 SQLite 表（`admins`, `sessions`, `settings`, `nodes`, `users`, `assignments`, `traffic_daily`, `traffic_total`, `activity_daily`, `audit`）；
   - 仅保留 2 个 Agent 接口：`POST /api/agent/join` 与 `POST /api/agent/sync`；
   - 用户和授权变更会立即更新受影响节点的目标版本。节点按 60 秒周期拉取，应用成功后立即确认，确认失败时由下次同步补报。同步时仍会检查超额和跨月恢复；
   - 行为分析默认保留 30 天，可调 1–90 天。日志轮转后从上次读到的位置补读，最多追踪两个保留分片。Agent 重启或旧分片已被清理时，访问次数仍可能偏少；
   - 流量日明细保留 180 天。累计额度和历史总量单独按用户与节点保存，清理明细不影响累计值。旧版 v2 数据库首次打开时从现存明细回填，已经删除的明细无法恢复。永久删除用户仍会删除其流量记录；
   - 在线更新使用 GitHub Release + `SHA256SUMS` 严格校验与空库 `--check` 自检。
3. **`install-singbox.sh`**（轻量交互壳）：
   - 仅负责依赖安装、systemd/OpenRC 服务管理、升级备份（保留最近 3 份）与菜单输入，全部状态校验与 CRUD 均委托给 `singbox-plus state`。

---

## 🛠️ 管理面板快捷呼出

```bash
sb
```

```text
==============================
 sing-box 管理面板  v2026.12.31.2
==============================
1)  查看节点直链
2)  查看 Clash YAML
3)  添加节点
4)  删除节点
5)  修改节点
6)  落地管理
7)  用户管理
8)  流量统计
9)  分流管理
10) 中控连接管理
11) sing-box 管理
0)  退出
==============================
```

---

## 🎛️ 可选网页中控部署（`center-panel`）

从 GitHub Release 下载对应架构的 `center-panel-<ver>-linux-<arch>.tar.gz` 并解压至 `/usr/local/bin/center-panel`（仅监听本机回环地址，由 Nginx 反向代理提供 HTTPS）：

```bash
# 首次初始化管理员（密码至少 12 位；支持 ADMIN_PASSWORD 环境变量或无回显交互输入）
center-panel --init-admin admin --data-dir /var/lib/singbox-center

# 启动服务（默认 127.0.0.1:8099）
center-panel --data-dir /var/lib/singbox-center --origin https://panel.example.com

# 数据库与管理员自检（无管理员退出码 3）
center-panel --check --data-dir /var/lib/singbox-center

# 自动配置 systemd / OpenRC 开机自启与崩溃拉起（需 root）
center-panel --install-service --data-dir /var/lib/singbox-center --origin https://panel.example.com

# 移除开机自启服务（保留数据目录）
center-panel --uninstall-service
```

### 反向代理与限流

中控只对来自回环地址的连接读取转发头，按单层本机反代处理。优先使用 `X-Forwarded-For` 最右端的地址，缺少该头时读取 `X-Real-IP`。请让本机反代覆盖这两个请求头，并传递与 `--origin` 一致的 Host。多层反代应先在可信代理层解析客户端地址。

```nginx
location / {
    proxy_pass http://127.0.0.1:8099;
    proxy_read_timeout 140s;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Real-IP $remote_addr;
}
```

### 源码构建
```bash
cd singbox-plus
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o singbox-plus ./cmd/singbox-plus
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o center-panel ./cmd/center-panel
```

### 节点接入中控
在网页中控新增服务器获得一次性接入码后，在节点执行 `sb` → `10) 中控连接管理` → `1) HTTPS 连接中控`，粘贴 `HTTPS地址|接入码`，选择是否导入本机现有用户即可完成接入。

> **协议说明**：本版使用 `PROTOCOL = 2`，不兼容旧版 v1 Agent 与旧版 `bbolt` 账本。升级后请同时更新中控与节点并重新接入。

### 配置生效与订阅

- 新登录的中控会话有效期为 7 天。订阅弹窗可分别复制通用、Clash / Mihomo 和 V2Ray 链接。
- 增删或修改入口、刷新地址后，节点会在本地提交完成后通知运行中的 Agent 立即同步。通知失败时仍有定期同步。主备落地的探测结果显示在节点表和中控服务器详情中，中控显示最近一次同步的快照。上次切换时间仅记录当前监控进程观测到的切换。
- 节点在核心重启前尝试通知运行中的 Agent 采样。Agent 不在线、采样异常或超时仍可能产生统计缺口。用户改名等未改变核心配置的操作通常无需重启。增删生效用户或更换生效凭据仍可能重启核心，短暂中断现有连接。
- 本地导出和中控订阅共享四种协议的代理参数与分享链接编码。本地 YAML 默认包含 `DIRECT` 和 `GEOIP,CN,DIRECT`，中控默认使用 `MATCH,PROXY`，可在设置中自定义模板。

## 📂 文件与路径结构

| 路径 | 说明 |
| :--- | :--- |
| `/usr/local/bin/sb` | 管理面板快捷入口命令 |
| `/usr/local/libexec/singbox-plus` | 节点端纯静态 Go 辅助工具（无 SQLite 依赖） |
| `/usr/local/bin/center-panel` | 可选网页中控纯静态 Go 二进制（独立管理机部署） |
| `/etc/sing-box/config.json` | sing-box 服务端核心运行配置 |
| `/etc/sing-box/sb.json` | 节点、落地池、用户与分流配置（JSON，权限 `600`） |
| `/etc/sing-box/cert/` | TUIC v5 自签证书目录 |
| `/var/log/sing-box/` | sing-box 不可变分片日志目录 |
| `/var/lib/singbox-failover/status.json` | 主备落地故障切换状态文件 |
| `/var/lib/singbox-agent/state.json` | 可选中控 Agent 状态与待上报缓存（权限 `600`） |
| `/etc/singbox-agent/config.json` | 可选中控 Agent 绑定配置（权限 `600`） |
| `/var/lib/singbox-center/center.db` | 中控 SQLite 数据库（独立管理机） |
| `/root/singbox-node-info.txt` | 节点直链及参数信息汇总 |
| `/root/singbox-nodes.yaml` | 预生成的 Clash YAML 代理配置文件 |

---

## ⚙️ 系统兼容性与注意事项

- **系统支持**：Debian 10+ / Ubuntu 20.04+ / CentOS 7+ / Rocky / AlmaLinux / Alpine 3.16+ / Docker / LXC。
- **端口预留**：`127.0.0.1:41453`（V2Ray Stats API）和 `127.0.0.1:41452`（主备切换 Clash API）仅监听回环地址。
- **全链路零 Python 依赖**：节点端与中控端均无需 Python 或 `grpcurl`。

## 回归测试

```bash
(cd singbox-plus && go test -race ./... && go vet ./...)
bash -n install-singbox.sh
for t in tests/{menu,update-binary,installer,rule-set-http-client}.sh; do bash "$t" || exit 1; done
```

Linux 集成测试还需要 `jq`、`ip`、`unshare` 和项目发布的核心。运行 `sudo bash tests/runtime-linux.sh /path/to/singbox-plus /path/to/sing-box`，测试会在独立网络命名空间和临时目录内执行安装、修改分流、升级、启动与重启。系统服务管理和公网地址探测使用模拟值。
