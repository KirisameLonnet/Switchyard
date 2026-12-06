# Delivery B 验收夹具运行说明

本目录包含 Switchyard 交付 B（OpenWrt + OPNsense + 多站点网格 + 浏览器控制面）全量验收夹具与 Go 辅助工具，不引入 Python 运行时。

## 前置准备

1. 已在仓库根目录完成构建（`make bootstrap` 与 `npm --prefix web run build`）。
2. 已准备本地 GNS3、rootless Docker、etcd 测试二进制以及 Playwright 浏览器依赖。
3. 静态校验无需启动 GNS3：
   ```sh
   sh -n internal/integration/deliveryb/*.sh internal/integration/deliveryb/qemu-system-x86_64 internal/integration/deliveryb/pf-underlay-boot
   for f in internal/integration/deliveryb/*.cjs; do node --check "$f"; done
   go vet ./internal/integration/deliveryb/...
   go test ./internal/integration/deliveryb/...
   ```

## 关键环境变量

| 变量 | 说明 | 默认值 |
|---|---|---|
| `SWITCHYARD_PERSONAL_LAB` | 实验工作目录（`full` 模式留空自动在 `TMPDIR` 下创建） | 自动创建临时目录 |
| `SWITCHYARD_PRIOR_LAB` | 提供 `payload.iso`、`enrollment-transport-*`、`personallab` 等预构建介质的目录 | 无 |
| `SWITCHYARD_BROWSER_DIR` | 包含 `node_modules/playwright` 的目录 | 无 |
| `SWY_CHROME` | Chromium Headless Shell 可执行文件路径 | 自动探测 `$HOME/.cache/ms-playwright` |
| `DOCKER_HOST` | Rootless Docker 套接字地址 | `unix://$HOME/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock` |
| `SWITCHYARD_ETCD_TEST_BINARY` | 隔离控制器使用的 etcd 可执行文件 | `$HOME/.cache/switchyard/isolated-tmp/etcd-3.6.17/etcd` |
| `SWITCHYARD_NIGHT_CANDIDATE` | 归档并验收的 Git 提交 | `HEAD` |
| `SWITCHYARD_NIGHT_RUNNER` | 阶段编排脚本 | `rehearsal-stages.sh` |
| `SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP` | 控制器外部访问地址 | `192.168.10.14` |
| `SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT` | 控制器外部访问端口 | `8445` |

## 从干净 Checkout 启动

全量交付 B 验收：
```sh
SWITCHYARD_PRIOR_LAB=/path/to/lab-media \
SWITCHYARD_BROWSER_DIR=/path/to/playwright-env \
sh internal/integration/deliveryb/run-delivery-b.sh full
```

针对已运行的实验目录单独执行 `local-underlay` 预检：
```sh
SWITCHYARD_PERSONAL_LAB=/path/to/live-lab \
sh internal/integration/deliveryb/run-delivery-b.sh local-underlay
```

切回常驻开发控制器并清理实验：
```sh
sh internal/integration/deliveryb/run-delivery-b.sh restore-8445
SWITCHYARD_PERSONAL_LAB=/path/to/live-lab \
sh internal/integration/deliveryb/run-delivery-b.sh cleanup
```
