# 版本兼容表与安装包

本文列出 Switchyard 安装包、支持的平台与组件版本，以及 `deb`、`ipk` 和静态二进制的安装、升级步骤。控制面架构与部署形态见 [deployment.md](deployment.md)，各平台节点操作见 [platform-linux.md](platform-linux.md)、[platform-openwrt.md](platform-openwrt.md) 和 [platform-opnsense.md](platform-opnsense.md)。

## 安装包

`make packages` 在 `dist/` 下生成以下文件，并写入 `dist/SHA256SUMS`：

| 文件 | 用途 |
| --- | --- |
| `switchyard_0.1.0_amd64.deb` | Debian 公共包：`switchyard` 二进制、LICENSE 和 `switchyard` 系统用户。 |
| `switchyard-control_0.1.0_amd64.deb` | Debian 系控制面：systemd 单元、etcd/serve 配置模板。 |
| `switchyard-node_0.1.0_amd64.deb` | Debian 系 Linux 节点：`switchyard-node`、`switchyard-node-restore` 与 `switchyard-binding` 单元。 |
| `switchyard_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 公共包：`switchyard` 二进制与 LICENSE。 |
| `switchyard-control_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 控制面：procd 脚本、UCI 与 etcd/serve 配置模板。 |
| `switchyard-node_0.1.0_x86_64.ipk` | ImmortalWrt / OpenWrt 节点：`switchyard_fw4` procd 服务。 |
| `switchyard_0.1.0_linux_amd64.tar.gz` | Linux amd64 静态二进制，含 `LICENSE`。 |
| `switchyard_0.1.0_freebsd_amd64.tar.gz` | FreeBSD amd64 静态二进制，用于 OPNsense 节点，含 `LICENSE`。 |

三个包可以同机共存：`switchyard` 只含二进制和 LICENSE，`switchyard-node` 与 `switchyard-control` 依赖它并只安装各自的单元、配置和模板。宿舍 wrtdorm 这类同时承担节点、etcd 成员和 `serve` 的主机可以一次装齐。`deb` 和 `ipk` 中的 `/etc/switchyard/*.yaml`、`*.json` 与 `/etc/config/switchyard` 标记为配置文件（Debian `conffiles`、OpenWrt 配置文件），升级时保留本地修改。含凭据的 `/etc/switchyard/*.yaml` 和 `serve*.json` 安装权限为 `0600`；Debian 上属主为 `switchyard`（与 systemd 单元的 `User=` 一致），OpenWrt 上为 `root`。`/etc/config/switchyard` 不含凭据，保持 `0644`。

## 节点平台

| 平台 | 验证版本 | 架构 | 安装方式 |
| --- | --- | --- | --- |
| OpenWrt | 25.12.6 | x86_64 | `switchyard-node` / `switchyard-control` ipk |
| ImmortalWrt | 24.10.4 | x86_64 | `switchyard-node` / `switchyard-control` ipk |
| OPNsense | 26.1.11_10（FreeBSD 14.3） | amd64 | `switchyard_0.1.0_freebsd_amd64.tar.gz` 与仓库内原生脚本 |
| Debian | 12 及以上 | amd64 | `switchyard-node` deb |

未列入上表的固件版本继续拒绝安装。升级路由器固件前先在复刻环境验证新版本，验证通过后再更新本表；流程见 [deployment.md](deployment.md#原生部署)。

## 控制面平台

| 主机 | 版本 | 组件 |
| --- | --- | --- |
| 公司 Debian LXC | Debian 12 及以上，systemd 252 及以上 | 两套 etcd、PostgreSQL 17、Kratos、`serve` |
| 宿舍 ImmortalWrt | 24.10.4，x86_64 | 两套 etcd、本机 Kratos、`serve`；Kratos 与 `serve` 的数据库连接公司 PostgreSQL |
| nosla-fra 仲裁 | Fedora，systemd | 两套 etcd |

宿舍的 `serve` 与 Kratos 都使用公司 PostgreSQL。`ory.whoami` 指向宿舍本机 Kratos 的 HTTPS 监听器（`https://127.0.0.1:PORT` 或 `https://[::1]:PORT`），不经过自制代理。

## 组件版本

| 组件 | 版本 | 适用位置 | 说明 |
| --- | --- | --- | --- |
| Switchyard | 0.1.0 | 全部 | 包版本与二进制版本一致；可用 `make packages VERSION=...` 覆盖。 |
| etcd | 3.6.17 | 三地控制面 | 意图集群与恢复权威各一套，均使用 mTLS。 |
| PostgreSQL | 17 | 公司 LXC | 产品身份存储；宿舍 Kratos 与 `serve` 远程连接。 |
| Kratos | 26.2.0 | 公司 LXC、宿舍 | 需要原生 `code` 恢复与 `use_continue_with_transitions`。 |
| nftables | 1.1.1（ImmortalWrt 24.10.4）、1.1.6（OpenWrt 25.12.6） | 路由器节点 | 节点原生规则安装与回读。 |
| BIRD | 2.17.1 | ImmortalWrt 24.10.4 | Linux 路由节点的默认下一跳与只读诊断。 |
| FRR | 10.6.1 | OPNsense 26.1.11 | OPNsense 网关与 PF 集成。 |
| iproute2 | 6.11 | ImmortalWrt 24.10.4 | RPDB 与路由表操作。 |
| systemd | 252 及以上 | Debian 12 及以上 | 控制面与 Linux 节点服务管理。 |
| procd | ImmortalWrt 24.10.4 / OpenWrt 25.12.6 | 路由器 | 服务自启与重启。 |
| Go | 1.26 | 构建 | `go.mod` 的最低版本。 |
| nFPM | 2.49.1 | 构建 | 固定版本，通过 `go run ...@v2.49.1` 调用。 |

## Debian 系安装

节点包：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-node_0.1.0_amd64.deb
sudo systemctl daemon-reload
# 按 platform-linux.md 生成 /etc/switchyard/node.json 与 /etc/switchyard/node.seed
sudo systemctl enable --now switchyard-node.service switchyard-node-restore.service switchyard-binding.service
```

控制面包：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-control_0.1.0_amd64.deb
sudo systemctl daemon-reload
# 编辑 /etc/switchyard/etcd-intent.yaml、etcd-recovery.yaml、serve*.json 和证书
sudo systemctl enable --now switchyard-etcd-intent.service \
  switchyard-etcd-recovery.service switchyard-serve.service
```

`switchyard-node` 与 `switchyard-control` 可同时安装，先后顺序不限；两者都依赖 `switchyard` 公共包。控制面拆分运行时改用 `switchyard-serve-api.service`、`switchyard-serve-compiler.service` 和 `switchyard-serve-coordinator.service`，并分别生成 `serve-api.json`、`serve-compiler.json`、`serve-coordinator.json`。一体单元与 API、协调单元互斥，编译单元可并存。

升级：

```sh
sudo dpkg -i switchyard_0.1.0_amd64.deb switchyard-node_0.1.0_amd64.deb switchyard-control_0.1.0_amd64.deb
sudo systemctl daemon-reload
sudo systemctl restart switchyard-etcd-intent.service switchyard-etcd-recovery.service switchyard-serve.service
```

`dpkg` 遇到本地修改过的配置文件会提示保留或替换；选择保留后按新版模板合并新增字段。升级前先备份 `/etc/switchyard` 与 etcd 数据目录。

## ImmortalWrt / OpenWrt 安装

```sh
opkg install switchyard_0.1.0_x86_64.ipk switchyard-node_0.1.0_x86_64.ipk
/etc/init.d/switchyard_fw4 enable
/etc/init.d/switchyard_fw4 start

opkg install switchyard_0.1.0_x86_64.ipk switchyard-control_0.1.0_x86_64.ipk
/etc/init.d/switchyard enable
/etc/init.d/switchyard start
```

控制面安装后编辑 `/etc/config/switchyard` 与 `/etc/switchyard/*.yaml`、`*.json`。etcd 数据目录默认为 `/srv/switchyard/etcd-intent` 和 `/srv/switchyard/etcd-recovery`，保留项见 `/usr/share/doc/switchyard/sysupgrade.conf`。`switchyard-node` 与 `switchyard-control` 可同时安装，先后顺序不限；两者都依赖 `switchyard` 公共包。

升级：

```sh
opkg install switchyard_0.1.0_x86_64.ipk switchyard-node_0.1.0_x86_64.ipk switchyard-control_0.1.0_x86_64.ipk
/etc/init.d/switchyard restart
```

包内配置文件按 OpenWrt 配置文件处理，`opkg` 升级保留本地修改。固件升级前确认 `/etc/sysupgrade.conf` 包含 `/etc/config/switchyard`、`/etc/switchyard/`、`/etc/init.d/switchyard`、`/usr/sbin/switchyard`、`/usr/sbin/etcd` 和 `/srv/switchyard/`。

## 静态二进制

Linux amd64：

```sh
tar xzf switchyard_0.1.0_linux_amd64.tar.gz
sudo install -m 0755 switchyard /usr/local/sbin/switchyard
```

FreeBSD amd64（OPNsense）：

```sh
tar xzf switchyard_0.1.0_freebsd_amd64.tar.gz
sudo install -m 0755 switchyard /usr/local/sbin/switchyard
```

OPNsense 还需安装 [configd 动作](../../internal/platform/opnsense/native/actions_switchyard.conf)、[受管规则脚本](../../internal/platform/opnsense/native/scoped_filter.php)、[rc 恢复服务](../../internal/platform/opnsense/native/switchyard_gateway) 与 [rc.conf 配置](../../internal/platform/opnsense/native/switchyard_gateway.rc.conf)，步骤见 [platform-opnsense.md](platform-opnsense.md)。

升级静态二进制时替换文件并重启对应服务；配置与数据目录不变。

## 可复现构建

```sh
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) make packages
sha256sum -c dist/SHA256SUMS
```

默认的 `SOURCE_DATE_EPOCH` 取当前 HEAD 的提交时间。发布时把实际使用的值写入发布说明；从同一提交重建时显式传入该值，才能得到相同摘要：

```sh
SOURCE_DATE_EPOCH=<发布记录中的值> make packages
sha256sum -c dist/SHA256SUMS
```

cherry-pick、rebase 或重新提交会改变 HEAD 时间，因此不能只依赖默认值复现已发布的包。

构建使用 `-trimpath`、`-buildvcs=false`、固定 `-buildid=` 和 `SOURCE_DATE_EPOCH`。同一提交、同一 Go 与 nFPM 版本应得到相同的二进制和包摘要。`dist/` 已在 `.gitignore` 中。
