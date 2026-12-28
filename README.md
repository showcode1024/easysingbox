# 🚀 sing-box 一键安装与管理面板

## 📦 快速安装

### 1. 默认极速安装（推荐）
指定端口并使用预设默认参数（如需同时开启 SS-2022 / Snell v6 可附带 `ss2022=端口`、`snell=端口`）：
```bash
curl -Ls -o install-singbox.sh https://raw.githubusercontent.com/showcode1024/singbox-auto/main/install-singbox.sh && bash install-singbox.sh vless=41454 tuic=41454 -y
```

### 2. 仅安装核心与面板（按需在面板建节点）
```bash
curl -Ls -o install-singbox.sh https://raw.githubusercontent.com/showcode1024/singbox-auto/main/install-singbox.sh && bash install-singbox.sh
```

## 📖 命令行参数详解

| 参数名称 | 示例值 | 说明 |
| :--- | :--- | :--- |
| `vless` | `vless=41454` | 指定 VLESS Reality 节点端口（`10000-65535`）。 |
| `tuic` | `tuic=41454` | 指定 TUIC v5 节点端口（`10000-65535`）。 |
| `ss2022` | `ss2022=41455` | 指定 Shadowsocks 2022（`2022-blake3-aes-128-gcm`，TCP+UDP，不可复用端口）节点端口（`10000-65535`）。 |
| `snell` | `snell=41456` | 指定 Snell v6（TCP，固定 `mode: default`，可与 TUIC UDP 复用端口）节点端口（`10000-65535`）。 |
| `-y` / `--yes` | `-y` | 静默使用预设默认密钥与 SNI，跳过交互提问。 |

> 已存在有效的 `/etc/sing-box/state.db` 时，重新运行安装脚本会自动沿用，不会覆盖。

---

## ✨ 架构与特性

全仓库采用**单一 Go 模块（`singbox-plus/`）**，编译产出两个纯静态 Linux 二进制（`CGO_ENABLED=0`，无动态链接依赖）：

1. **`singbox-plus`**（节点端辅助工具，**不含 SQLite**）：
   - `wrap`：不可变分片日志轮转（4 MiB × 保留 2 个历史分片）；
   - `stats`：零依赖 h2c gRPC V2Ray StatsService 查询；
   - `parse-landing`：落地分享链接（VLESS Reality / TUIC v5 / SOCKS5 / Shadowsocks）规范化解析；
   - `failover`：主备落地自动故障切换与回切；
   - `config`：`state.db` 渲染、导出、`sing-box check` 校验、原子提交与 `.recovery` 回滚；
   - `state`：节点 / 落地 / 用户 / 分流域名 / Rule Set / 展示 IP 的强类型 CRUD 与中文表格输出；
   - `agent`：Protocol v2 轻量中控客户端（60s 单循环采样与同步、幂等 `report_id` 防双计、纯内存域名/来源 IP 每日计数聚合、`401` 自动解绑回归单机）。
2. **`center-panel`**（可选网页中控，纯 Go + `modernc.org/sqlite` + `//go:embed`）：
   - 单文件静态二进制，内置网页界面与 9 张表精简 SQLite Schema（`admins`, `sessions`, `settings`, `nodes`, `users`, `assignments`, `traffic_daily`, `activity_daily`, `audit`）；
   - 仅保留 2 个 Agent 接口：`POST /api/agent/join` 与 `POST /api/agent/sync`；
   - 使用 `desired_hash` 变更驱动 `revision`，自动处理新增/禁用/超配额/跨月恢复；
   - 行为分析按天保留（默认 30 天，可调 1–90 天），展示每日访问趋势、域名 Top 与来源 IP Top；流量按天保留 180 天；
   - 在线更新使用 GitHub Release + `SHA256SUMS` 严格校验与空库 `--check` 自检。
3. **`install-singbox.sh`**（轻量交互壳）：
   - 仅负责依赖安装、systemd/OpenRC 服务管理、升级备份（保留最近 3 份）与菜单输入，全部状态校验与 CRUD 均委托给 `singbox-plus state`。

---

## 🛠️ 管理面板快捷呼出

```bash
sb
```

```text
=== sing-box 管理面板 ===
1) 查看节点      2) 添加节点      3) 修改节点      4) 删除节点
5) 落地节点池    6) 用户管理      7) 分流/RuleSet  8) 更新面板
9) 卸载          10) 中控连接管理 11) sing-box 管理 0) 退出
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

### 源码构建
```bash
cd singbox-plus
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o singbox-plus ./cmd/singbox-plus
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o center-panel ./cmd/center-panel
```

### 节点接入中控
在网页中控新增服务器获得一次性接入码后，在节点执行 `sb` → `10) 中控连接管理` → `1) HTTPS 连接中控`，粘贴 `HTTPS地址|接入码`，选择是否导入本机现有用户即可完成接入。

> **协议说明**：本版使用 `PROTOCOL = 2` 与 9 张表精简结构，不兼容旧版 v1 Agent 与旧版 `bbolt` 账本。升级后请同时更新中控与节点并重新接入。

---

## 📂 文件与路径结构

| 路径 | 说明 |
| :--- | :--- |
| `/usr/local/bin/sb` | 管理面板快捷入口命令 |
| `/usr/local/libexec/singbox-plus` | 节点端纯静态 Go 辅助工具（无 SQLite 依赖） |
| `/usr/local/bin/center-panel` | 可选网页中控纯静态 Go 二进制（独立管理机部署） |
| `/etc/sing-box/config.json` | sing-box 服务端核心运行配置 |
| `/etc/sing-box/state.db` | 节点、落地池、用户与分流状态（JSON，权限 `600`） |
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
