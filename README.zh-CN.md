# Switchyard

[English](README.md) | 简体中文

Switchyard 是一个自托管的网络出口策略管理平台，支持 Linux、OpenWrt 和 OPNsense。通过 Web 界面管理接入设备、配置分流规则，并将策略下发到网关。

## 路由与分流

- IPv4 / IPv6 分流，支持来源地址、目标地址、域名、协议和端口匹配
- 自定义规则顺序、默认出口、备用出口和访问阻断
- 地址、域名、服务和出口分组，可在多条规则中复用
- 本地与跨站出口选择
- 导入已有 UCI、BIRD 和 PF 规则

![策略编辑：设置来源地址、目标地址、域名和处理方式](docs/images/policy-editor.png)

## 设备与网关

- 集中查看网关接口和接入设备，支持 LAN 与 WireGuard 客户端发现
- 按设备配置上网出口与分流策略
- 查看路由路径和连通性诊断

![设备发现：查看设备名称、接入接口、地址和状态](docs/images/devices.png)

## 发布与运维

- 发布前预览规则差异和流量影响，支持历史版本对比
- 查看各网关的下发进度、生效版本和配置冲突
- 多租户管理、操作授权和审计记录
- 备份与恢复
- HTTP / gRPC API、Prometheus 指标和 OpenTelemetry 追踪

![发布状态：查看版本记录和网关上的策略生效情况](docs/images/deployment-status.png)

## 安装与文档

支持独立进程部署，也提供 Kubernetes / k3s Helm chart。Web 控制台适配桌面和移动端。

- [安装部署](docs/zh-CN/deployment.md)
- [版本兼容表](docs/zh-CN/compatibility.md)
- [使用文档](docs/zh-CN/README.md)
- [构建与开发](docs/zh-CN/development.md)

项目处于 1.0 前开发阶段，平台支持情况见[项目状态](docs/zh-CN/status.md)。

## 许可证

[Apache-2.0](LICENSE)。第三方文件的许可见[许可证说明](docs/zh-CN/development.md#许可证说明)。
