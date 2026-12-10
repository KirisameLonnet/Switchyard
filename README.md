# Switchyard

English | [简体中文](README.zh-CN.md)

Switchyard is a self-hosted network egress policy manager for Linux, OpenWrt and OPNsense. Its web interface lets you manage connected devices, configure routing rules and deploy policies to gateways.

## Routing policies

- IPv4 / IPv6 rules matching source addresses, destination addresses, domains, protocols and ports
- Custom rule order, default routes, fallback egresses and traffic blocking
- Reusable address, domain, service and egress groups
- Local and remote-site egress selection
- Import of existing UCI, BIRD and PF rules

![Policy editor: source and destination addresses, domains and actions](docs/images/policy-editor.png)

## Devices and gateways

- Central gateway interface and device inventory, with LAN and WireGuard client discovery
- Per-device egress selection and routing policies
- Route inspection and connectivity diagnostics

![Device discovery: names, interfaces, addresses and status](docs/images/devices.png)

## Deployment and operations

- Rule diffs and traffic impact previews before deployment, with version comparison
- Per-gateway deployment progress, active versions and configuration conflicts
- Multiple tenants, access permissions and audit records
- Backup and recovery
- HTTP / gRPC APIs, Prometheus metrics and OpenTelemetry tracing

![Deployment status: version history and policy status on a gateway](docs/images/deployment-status.png)

## Installation and documentation

Run as a standalone process or deploy with the Kubernetes / k3s Helm chart. The web console supports desktop and mobile browsers.

- [Installation](docs/en/deployment.md)
- [User documentation](docs/en/README.md)
- [Building and development](docs/en/development.md)

The project is in pre-1.0 development. See [project status](docs/en/status.md) for platform support.

## License

[Apache-2.0](LICENSE). See [license notes](docs/en/development.md#license-notes) for third-party files.
