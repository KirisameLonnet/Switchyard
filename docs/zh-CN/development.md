# 开发指南

[English](../en/development.md) | 简体中文

本文说明如何从源码构建 Switchyard、运行测试、重新生成 API，以及如何维护规范。所有改动遵循的工程约定见 [AGENTS.md](../../AGENTS.md)。

## 前置条件

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| Go | 1.26 或更新（`go.mod` 声明 `go 1.26.0`） | `cmd/`、`internal/`、`api/` 下的全部代码 |
| Node.js / npm | Node.js 24、npm 12 | `web/` 控制台及仓库检查脚本 |
| make、Git | 近期版本 | 仓库目标、子模块 |
| curl、unzip、sha256sum | 任意 | `api/generate.sh`（下载经校验和核对的 `protoc` 36.1） |

以下工具仅集成测试需要，可选：etcd v3.6.17 linux/amd64 二进制、Docker（PostgreSQL）、Chromium 可执行文件、QEMU/GNS3 镜像。见[集成测试](#集成测试)。

## 构建

```sh
# 单一二进制：控制器、运维命令、节点 agent、离线分析
CGO_ENABLED=0 go build -trimpath -o bin/switchyard ./cmd/switchyard
bin/switchyard            # 输出子命令列表

# 容器镜像（最终阶段为 scratch，以 65532:65532 运行）
docker build -f deploy/Dockerfile -t switchyard:local .
```

节点 agent 用常规的 `GOOS`/`GOARCH` 交叉编译。平台相关的 agent 代码按构建标签（`_linux`、`_freebsd`、`_unix`）拆分，OPNsense agent 以 `GOOS=freebsd` 构建。

### 控制台

控制台位于 [`web/`](../../web)，使用 Umi、React、TypeScript、Ory Elements 和 Ant Design。

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web run patch:history      # 必需：build、test、typecheck 都会先检查该补丁
npm --prefix web run typecheck
npm --prefix web test
npm --prefix web run build
```

将 `switchyard serve` 的 `webRoot` 指向构建输出。正式服务以同源 HTTPS 提供登录和控制台页面。本机调试环境和浏览器测试见 [web/README.zh-CN.md](../../web/README.zh-CN.md)。

## 测试

### 单元测试

```sh
test -z "$(gofmt -l cmd internal api)"
go vet ./...
go test ./...
```

`go test ./...` 运行纯单元测试。集成测试与单元测试位于同一包（多为 `*_isolated_test.go`），未提供所需环境时会**自行跳过**，因此 `go test ./...` 通过只代表部分检查通过。

### 集成测试

集成测试连接真实的 etcd、PostgreSQL、Kratos、Linux 网络命名空间、QEMU 来宾或 GNS3 拓扑，每项由环境变量启用。常用变量：

| 变量 | 启用内容 |
| --- | --- |
| `SWITCHYARD_ETCD_TEST_BINARY` | 已核对的 etcd v3.6.17 linux/amd64 二进制路径，用于 etcd 适配器与控制器测试。leader 迁移的 netem 测试还需要在回环上使用 `tc netem` 的权限，可在非特权网络命名空间中运行；缺少该权限时测试跳过并输出原因。 |
| `SWITCHYARD_ETCDCTL_TEST_BINARY`、`SWITCHYARD_ETCDUTL_TEST_BINARY` | 已核对的 etcdctl 与 etcdutl v3.6.17 二进制，供 `TestSnapshotRestoreDrill` 使用；与 `SWITCHYARD_ETCD_TEST_BINARY` 一起设置才运行，缺省跳过。演练步骤见 [etcd 快照与异地备份](backup.md#恢复演练)。 |
| `SWITCHYARD_ISOLATED_PG_ICS432=only-network-none-v1` | 隔离容器中的 PostgreSQL 身份库测试 |
| `SWITCHYARD_SERVE_TEST_MODE`、`SWITCHYARD_SERVE_ISOLATED` | `serve` 端到端测试 |
| `SWITCHYARD_CHROMIUM` | 浏览器测试（`npm --prefix web run test:browser` 及控制台流程） |
| `SWITCHYARD_OPENWRT_TEST_APPLY`、`SWITCHYARD_PF_TEST_APPLY`、`SWITCHYARD_PF_TEST_GUARDED` 等 | 针对 OpenWrt、OPNsense 来宾的原生安装测试 |
| `SWITCHYARD_QEMU_ROOT`、`SWITCHYARD_GNS3_ROOT` 等 | 多节点 QEMU 与 GNS3 验收拓扑 |

其中许多测试会创建网络命名空间或虚拟机，需要相应权限和预先准备的镜像，只应在可丢弃的测试主机上运行。GNS3「交付 B」验收夹具版本化保存在 [`internal/integration/deliveryb`](../../internal/integration/deliveryb)。

验收结果以 JSON 记录在 [`verification/`](../../verification)，写明环境、版本、命令及适用范围。文档或规范校验通过不能记为路由、隔离、故障恢复或吞吐测试通过。
### 现网接管复刻环境

按 2026-12-10 现场核查重建的接管演练环境位于 [`internal/integration/takeoverlab`](../../internal/integration/takeoverlab)。宿舍路由器与公司防火墙以 QEMU 来宾机运行与现场同版本的固件（ImmortalWrt 24.10.4、OPNsense 26.1.11_10），其余对象（TUN 后端、隧道、对端、两站控制面）以 Linux 网络命名空间物化真实内核对象：六条 TUN 出口（tun2、tun3 后端初始不可达而网卡 UP）、dnsmasq→门控→mosdns 解析链、既有 fwmark 与路由表、宿舍与 Ailelix 的 eBGP、wg0 的 21 个 peer、公司 OPNsense 的 route-to 到不做地址转换的 LXC 110、CT 120 伪装、Unbound 转发，以及两站控制面之间的 netem 延迟（控制面是两个对等站点，没有第三地仲裁）。全部地址为文档地址，不连接任何生产设备。

固件只从官方源下载并按官方 sha256 校验，缓存在 `~/.cache/switchyard/images`；仓库只放下载与校验脚本，不放镜像。QEMU 放在固定容器镜像中运行（挂 `/dev/kvm` 与 `/dev/net/tun`），不需要在宿主安装系统包。

```sh
sh internal/integration/takeoverlab/fetch-images.sh  # 下载并校验固件与离线包（一次性）
docker build -t switchyard-qemu:local internal/integration/takeoverlab/qemu   # 一次性
sh internal/integration/takeoverlab/lab.sh up      # 一条命令拉起全部命名空间与来宾机（内部用 sudo -n）
sh internal/integration/takeoverlab/lab.sh verify  # 连通性、来宾固件、TUN 通断、DNS 链与延迟
sh internal/integration/takeoverlab/lab.sh toggle tun0 down   # 后端不可达、链路仍 UP
sh internal/integration/takeoverlab/lab.sh reset   # 一条命令销毁全部命名空间、来宾机与 TAP
```

隔离：每个节点在独立网络命名空间（前缀 `swy1422-`）内，来宾机只挂在复刻内部的私有网桥上，不碰宿主防火墙与全局路由。OPNsense 26.1 发布源只提供 26.1.6，而现场是 26.1.11，所以首次 `up` 会先做一次“升级基底”：用一台只带用户态 NIC 的一次性来宾机经官方镜像执行 `opnsense-update -bkp`、重启、核对 `opnsense-version` 为 26.1.11_10，清掉 `config.xml` 后展平为 `~/.cache/switchyard/images/OPNsense-26.1.6-nano-amd64-to-26.1.11.qcow2`。这是整个流程里唯一访问公网的一步，且不属于复刻网络；之后每次 `up` 都从该缓存启动，复刻内的来宾机没有任何外网网卡。首次 `up` 约 8 分钟，之后约 1.5 分钟。删除该缓存文件即可重新生成。

运行时目录默认为 `/var/tmp/swy-takeover-lab`，`verify` 的机器可读结果写在该目录下的 `verify.json`。内存：ImmortalWrt 来宾 384 MiB，OPNsense 来宾 1536 MiB（升级基底阶段同时存在）。逐项对照现场事实的清单与每一项的“已复刻/差异/原因”见 [`verification/takeover-replica-2026-12-10.json`](../../verification/takeover-replica-2026-12-10.json)。切换演练的场景与记录要求见 `spec/modules/verification/real-network-takeover.yaml`。

### 本机控制台调试环境

[`tools/console-debug.sh`](../../tools/console-debug.sh) 启动隔离的 Kratos、PostgreSQL（经 Docker，需设置 `DOCKER_HOST`）、两个 etcd 实例和正式 `serve`。需要 `SWITCHYARD_ETCD_TEST_BINARY`、`SWITCHYARD_CHROMIUM` 和已构建的控制台。默认入口为 `https://127.0.0.1:8443/login`；设置 `SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP` 可监听其他本机 IPv4 地址。测试库只有一个账号 `admin` / `admin`，重启即重置，不得在该环境之外使用。

## API 生成

公共 API 以 Protobuf 定义在 [`api/switchyard/v1`](../../api/switchyard/v1)。Go 消息、gRPC 与 HTTP 服务/客户端以及 [`api/openapi.yaml`](../../api/openapi.yaml) 由其生成，控制台的 TypeScript 类型再由 OpenAPI 生成。

```sh
make api-generate   # 重新生成
make api-check      # 生成物与契约不一致时失败
```

`api/generate.sh` 目前只支持 Linux x86_64，会把 `protoc` 36.1 下载到 `~/.cache/switchyard/protoc` 并核对 SHA-256，以 `GOTOOLCHAIN=go1.27.4` 用 `go install` 安装四个固定版本的 protoc 插件（需要外网），并使用 `web/node_modules/.bin/openapi-typescript`（先执行 `npm --prefix web ci`）。OpenAPI 后处理器根据 Protobuf descriptor 核对必填标注，并补充资源 ID、提交前置条件等约束。协议标注和 OpenAPI 本身不执行校验，服务端仍逐个校验请求。

## 仓库检查

| 目标 | 内容 |
| --- | --- |
| `make go-check` | `gofmt` 检查、`go vet ./...`、`go test ./...` |
| `make web-check` | 控制台单元测试、类型检查和构建 |
| `make api-check` | API 生成物是否最新 |
| `make validate` | ICSM 规范校验（需要 ICSM 工具） |
| `make check` | 以上全部，加上 [`tools/check-workspace.mjs`](../../tools/check-workspace.mjs)（工具固定版本与技能一致性、文档链接、常见凭据模式）和 `git diff --check` |
| `make mcp-smoke` | 在实际工作区验证 MCP 握手（需要 ICSM 工具） |

这些检查不证明端到端路由能力或性能。

## 规范与 ICSM

需求、设计、接口、决策及证据以 YAML 维护在 [`spec/`](../../spec)。设计正文位于 `designDescriptions[].views[].description`，验收条件位于 `requirements`。[`spec/tasks.yaml`](../../spec/tasks.yaml) 是唯一的任务记录。仓库不维护 Markdown 设计文档、里程碑计划或 `tasks.md`；`docs/` 下是运维指南，并指回规范。

规范与任务由开发工具 **ICSM** 管理，它以 Git 子模块 `tools/icsm` 固定。固定版本见 [`tools/icsm.lock.json`](../../tools/icsm.lock.json)，技能安装在 [`.agents/skills/icsm`](../../.agents/skills/icsm/SKILL.md)。ICSM 上游仓库是私有的。没有访问权限时，仍可用上面的 Go 与 npm 命令构建、测试和修改 Switchyard；只有 `make bootstrap`、`make validate`、`make check` 和 `make mcp-smoke` 依赖它。

有 ICSM 访问权限时：

```sh
make bootstrap                            # 初始化固定子模块、构建工具、安装控制台依赖
make check
make mcp-smoke
./tools/icsm-cli status --json
./tools/icsm-cli todo --no-claim --json
```

修改规范后：

```sh
./tools/icsm-cli validate --json
./tools/icsm-cli --dry-run --json          # 退出码 4 表示存在待物化工作，不是 schema 校验失败
./tools/icsm-cli --no-commit --json        # 执行 reconcile；审阅差异后自行提交
git diff --check
git diff
```

reconcile 按规范生成任务和 Gate，不能为了得到空列表而删除它们。任务状态只通过 CLI 生命周期命令修改，不手改 `spec/tasks.yaml`。[`.mcp.json`](../../.mcp.json) 和 [`.codex/config.toml`](../../.codex/config.toml) 分别为 MCP 客户端和 Codex CLI 提供项目内的同一工具。MCP 默认只读，只有写会话显式传入 `ICSM_MCP_ALLOW_WRITE=1` 时才可写。

## Git 工作流

2026-12-10 首次公开推送前清理了提交元数据。历史验收记录保留运行时的原提交号，可通过[提交映射表](../commit-map-2026-12-10.tsv)查询公开历史中的对应提交（第一列为旧提交号，第二列为新提交号）。852 个映射提交的文件树和父子关系均保持一致；映射不改变制品摘要，也不扩大原验证范围。

- `main` 保持可审阅；功能使用短分支。
- 一次提交同时包含对应的规范、实现和验证变更。
- 禁止提交密钥、令牌、真实代理凭据或未脱敏的设备配置。`tools/check-workspace.mjs` 会拒绝常见的私钥和令牌模式。
- 提交前运行 `make check`；没有 ICSM 时运行 `make go-check web-check api-check`（`api-check` 需要外网和已安装的控制台依赖）。

## 许可证说明

Switchyard 使用 [Apache License 2.0](../../LICENSE)。以下文件保留上游许可：

- `.agents/skills/icsm/` 是从 ICSM 复制的 skill 文档，不适用 Switchyard 的许可证。私有 ICSM 源码以子模块依赖引用。
- `api/third_party/` 中的 Google API 定义按[其自身许可证](../../api/third_party/LICENSE.googleapis)分发。
