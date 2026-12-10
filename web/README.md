# Clear Track console

English | [简体中文](README.zh-CN.md)

This directory contains the Switchyard web console, *Clear Track* (晴轨). It is built with Umi, React, TypeScript, Ory Elements and Ant Design. In production, `switchyard serve` serves the login and console pages over same-origin HTTPS from the directory named by its `webRoot` setting.

Protocol fields follow the [Protobuf contracts](../api/switchyard/v1) and the [OpenAPI document](../api/openapi.yaml). The information architecture, interaction rules and visual standards are specified in the [console specification](../spec/modules/console/design.yaml).

## Layout

| Path | Contents |
| --- | --- |
| `src/api` | API client built on `openapi-fetch` with TypeScript types generated from OpenAPI |
| `src/auth` | Login and session handling with Ory Elements |
| `src/pages`, `src/components` | Console pages and shared components |
| `src/theme` | Clear Track theme tokens |
| `tests/` | Unit tests (`*.test.cjs`) and the browser smoke test |
| `scripts/patch-history.cjs` | Pinned compatibility patch that adapts Umi's `@umijs/history` import to the official `query-string` 10 (no custom parser); it checks dependency versions and the digests of the patched files |
| `design-review/` | Design prototype and screenshots kept as design reference (`proposal/`, `current/`, `implementation/`) |

## Build and test

Use Node.js 24 and npm 12:

```sh
npm ci --ignore-scripts
npm run patch:history     # build, test and typecheck refuse to run without this patch
npm run typecheck
npm test
npm run build
```

`make api-generate` at the repository root regenerates the OpenAPI document and the TypeScript types; `make api-check` verifies they are current.

The optional browser smoke test verifies the login boundary with a local Chromium executable:

```sh
SWITCHYARD_CHROMIUM=/path/to/chromium npm run test:browser
```

Browser workflows against a real `serve` with Kratos, PostgreSQL and etcd use the project's isolated `serve-console` test mode. Evidence: [console acceptance record](../verification/control-console-2026-11-25.json).

## Local debug stack

[`tools/console-debug.sh`](../tools/console-debug.sh) runs the console against an isolated Kratos, PostgreSQL, two etcd instances and a real `serve`.

- Required: `DOCKER_HOST`, `SWITCHYARD_ETCD_TEST_BINARY`, `SWITCHYARD_CHROMIUM`, and a completed console build.
- Default URL: `https://127.0.0.1:8443/login`. Set `SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP` to listen on another local IPv4 address; the HTTPS certificate and same-origin login URL follow it.
- The test database has a single account, `admin` / `admin`. It exists only in this stack and is reset on every restart. The production password policy is unchanged.
- Certificates and available scopes are written to `$SWITCHYARD_CONSOLE_DEBUG_STATE` (default `~/.cache/switchyard/console-debug`).
- The stack runs until the terminal stops it and picks up new console builds automatically.
- Inventory in this mode is signed synthetic test input. It is not evidence of a native network installation.
