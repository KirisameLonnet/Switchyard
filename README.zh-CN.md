# Switchyard

[English](README.md) | 简体中文

Switchyard 用来管理跨多台网关的 Internet 出口策略。你写明哪些来源走哪个出口、出口不可用时按什么顺序换备选、哪些流量要阻断，Switchyard 把它编译成 Linux（nftables、策略路由、BIRD）、OpenWrt（fw4）和 OPNsense（PF、FRR）的原生配置，装到你现有的网关上，并持续核对装上去的规则有没有被改动。

它面向小型多站点网络，比如家里的实验环境、几个办公点，或者宿舍加一台 VPS。这类网络里，每台网关往往各自长出一套规则和切换脚本。Switchyard 在 etcd 里只保存一份带版本的策略，改动要先预览、再提交，节点按签名阶段安装。网关被人手动改过、来源认不出、出口不可达时，Switchyard 会直接报告，不会自己悄悄改走直连。

Switchyard 不建隧道，不管理 WireGuard 对端，也不运行代理。它只使用网关上已有的接口和链路。

项目尚未发布 1.0。已交付的功能都在隔离测试环境（QEMU、Kubernetes/k3s、GNS3）中通过了验收，还没有在生产网络上验证过。具体验证了什么、有哪些已知限制，见[交付状态](docs/zh-CN/status.md)。

## 试一下

需要 Go 1.26 或更新版本。

```sh
git clone https://github.com/KirisameLonnet/Switchyard.git
cd Switchyard
CGO_ENABLED=0 go build -trimpath -o bin/switchyard ./cmd/switchyard
```

[`docs/examples/intent.json`](docs/examples/intent.json) 是一份小策略：实验网段走 `tunnel-a`，`tunnel-b` 作备选；访客网段阻断；其余流量走 `wan`。可以离线对它求值：

```sh
bin/switchyard analyze --tenant demo --version v1 --file docs/examples/intent.json

# tunnel-a 不可用、tunnel-b 可用：实验网段的流量回退到 tunnel-b
bin/switchyard evaluate --tenant demo --version v1 --file docs/examples/intent.json \
  --src 192.0.2.10 --dst 203.0.113.5 --protocol 6 --port 443 \
  --unavailable tunnel-a --available tunnel-b
# → "status":"routed","egress":"tunnel-b","tried":["tunnel-a","tunnel-b"]

# 未提供出口状态：结果为 "unknown"，不会隐式回退
bin/switchyard evaluate --tenant demo --version v1 --file docs/examples/intent.json \
  --src 192.0.2.10 --dst 203.0.113.5
# → "status":"unknown","reason":"egress-availability-unknown"
```

这些命令只读文件，不改动网络。`compare`、`diff` 和 `compile` 的用法见[离线意图分析](docs/zh-CN/intent-analysis.md)。

## 工作方式

所有功能都在一个二进制 `switchyard` 里。控制面运行 `switchyard serve`，其中包括 API、把冻结输入编译成确定性计划的编译器，以及推动发布的协调器。网络意图存放在 etcd，另一套 etcd 集群充当独立的恢复权威，账户和会话由 PostgreSQL 与 Ory Kratos 负责。

每台网关上运行同一个二进制作为节点 agent。它上报本机的接口和客户端，安装计划中属于自己的部分，并回传签名回执。日常操作在晴轨 Web 控制台里完成，也可以调用 gRPC 或 HTTPS API。

| 平台 | 使用的原生机制 | 测试环境 |
| --- | --- | --- |
| Linux | nftables、策略路由、BIRD、已有的 WireGuard 接口 | 网络命名空间和 QEMU 虚拟机 |
| OpenWrt | fw4、UCI、netifd、procd | OpenWrt 25.12.6 x86/64 |
| OPNsense | PF、FRR、configd | OPNsense 26.1.11_10（FreeBSD 14.3） |

控制面可以用自带的 Helm chart 部署到 Kubernetes 或 k3s，也可以直接运行 `switchyard serve`。

## 文档

搭建控制面、接入网关，从[部署指南](docs/zh-CN/deployment.md)开始。各平台分别见 [Linux](docs/zh-CN/platform-linux.md)、[OpenWrt](docs/zh-CN/platform-openwrt.md) 和 [OPNsense](docs/zh-CN/platform-opnsense.md)，备份与灾难恢复见[恢复](docs/zh-CN/recovery.md)。全部指南、设计规范和代码结构列在[文档索引](docs/zh-CN/README.md)里。

## 开发

`go test ./...` 运行单元测试。集成测试需要 etcd、PostgreSQL、网络命名空间或虚拟机，没配置时会自动跳过。`make check` 还会用 ICSM 校验规范；ICSM 是以子模块固定的私有开发工具，没有它也能构建和测试。详见[开发指南](docs/zh-CN/development.md)。

## 许可证

[Apache License 2.0](LICENSE)，有两处例外：`.agents/skills/icsm/` 是从 ICSM 工具复制来的文档，`api/third_party/` 中的 Google API 定义按[其自身许可证](api/third_party/LICENSE.googleapis)分发。
