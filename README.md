# compose-port-auditor

离线 Python CLI，用于在本地 preflight 或 CI gate 中扫描 Docker Compose 项目。它读取 Compose 文件、`.env` 文件和 README 运行说明，发现端口冲突、暴露面过大、默认凭据形态、健康检查缺失、危险卷挂载、网络配置不清、镜像标签未固定，以及 README 与 Compose 端口不一致。

项目目标是给 DevOps 和后端开发者一个轻量、可审计、容易接入 CI 的检查器。默认只依赖 Python 标准库；安装 PyYAML 后会使用 `yaml.safe_load`，未安装时会退回到内置的简化 YAML 解析器，覆盖常见 Compose 写法。

## 安装

```bash
python -m pip install .
```

开发安装：

```bash
python -m pip install -e ".[dev]"
```

只需要更完整 YAML 支持时：

```bash
python -m pip install ".[yaml]"
```

## 快速使用

扫描当前目录并输出 Markdown：

```bash
compose-port-auditor scan .
```

输出 JSON 到文件，自动创建父目录：

```bash
compose-port-auditor scan . --format json --output build/reports/compose-audit.json
```

作为 CI gate：发现 warning 及以上时退出码为 `2`。

```bash
compose-port-auditor scan . --check warning
```

只在 error 级别阻断：

```bash
compose-port-auditor scan . --check error
```

生成配置模板：

```bash
compose-port-auditor init-config --output .compose-port-auditor.yml
```

解释规则：

```bash
compose-port-auditor explain CPA001
compose-port-auditor explain
```

## 检测项

| Rule | 默认级别 | 内容 |
| --- | --- | --- |
| CPA001 | error | 多个服务复用相同 host 端口 |
| CPA002 | warning | 端口绑定到 `0.0.0.0` 或所有接口 |
| CPA003 | error | `privileged: true` |
| CPA004 | warning | 服务缺少 `healthcheck` |
| CPA005 | warning/error | 敏感 env key，默认凭据形态升为 error |
| CPA006 | warning/error | Docker socket、宿主机绝对路径或关键目录卷挂载 |
| CPA007 | warning | 镜像标签缺失或使用 `latest` 等不稳定标签 |
| CPA008 | warning | README 提到的端口与 Compose 发布端口不一致 |
| CPA009 | info/warning | 隐式默认网络或 host 网络 |

## 配置

`.compose-port-auditor.yml` 示例：

```yaml
severity_overrides:
  CPA009: info
allowed_public_ports:
  - 8080
allowed_sensitive_env:
  - PUBLIC_TOKEN_LABEL
allowed_dangerous_volumes:
  - /var/run/docker.sock:/var/run/docker.sock
require_healthcheck: true
ignore_rules: []
```

使用配置：

```bash
compose-port-auditor scan . --config .compose-port-auditor.yml
```

配置字段：

| 字段 | 说明 |
| --- | --- |
| `severity_overrides` | 按规则 ID 覆盖严重级别，例如 `CPA009: info` |
| `allowed_public_ports` | 允许绑定所有接口的 host 端口 |
| `allowed_sensitive_env` | 允许出现的敏感环境变量名 |
| `allowed_dangerous_volumes` | 允许的危险卷 source、target 或 `source:target` |
| `require_healthcheck` | 是否要求每个服务定义健康检查 |
| `ignore_rules` | 完全忽略的规则 ID 列表 |

## 输出格式

Markdown 适合人工阅读，JSON 适合自动化处理，JUnit 适合 CI 测试报告。

```bash
compose-port-auditor scan . --format markdown
compose-port-auditor scan . --format json
compose-port-auditor scan . --format junit --output build/reports/compose-audit.xml
```

JSON 顶层字段：

| 字段 | 说明 |
| --- | --- |
| `compose_files` | 被扫描的 Compose 文件绝对路径 |
| `env_files` | 被扫描的 env 文件绝对路径 |
| `readme_files` | 被扫描的 README 文件绝对路径 |
| `service_count` | 服务数量 |
| `summary` | `info`、`warning`、`error`、`total` 统计 |
| `findings` | 发现列表 |
| `metadata` | 扫描辅助信息，例如 README 中提取到的端口 |

`findings` 字段：

| 字段 | 说明 |
| --- | --- |
| `rule_id` | 稳定规则 ID |
| `title` | 简短标题 |
| `severity` | `info`、`warning`、`error` |
| `message` | 面向操作者的说明 |
| `service` | 相关服务名，项目级发现为空 |
| `location` | 相关文件位置，例如 env 文件 |
| `evidence` | 机器可读证据 |

## CI 示例

GitHub Actions：

```yaml
name: Compose Audit
on: [push, pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: python -m pip install .
      - run: compose-port-auditor scan . --format junit --output build/reports/compose-audit.xml --check warning
```

本地 preflight：

```bash
compose-port-auditor scan examples --format json --output build/audit.json --check error
```

## 示例项目

`examples/` 包含一个可直接启动的 Compose 文件：

```bash
cd examples
docker compose up
```

从项目根目录扫描：

```bash
compose-port-auditor scan examples --format markdown
```

## 限制

- 内置 YAML fallback 只覆盖常见 Compose 映射、列表和标量；复杂 anchor、merge key 和多行块建议安装 PyYAML。
- README 端口匹配基于文本提取，可能把非运行说明中的数字识别为端口。
- 规则是离线静态检查，不会连接 Docker daemon，也不会验证容器实际监听状态。
- 敏感 key 检测基于命名模式，不能证明值是否真实有效。
- 卷挂载风险以保守策略判断；某些受控开发环境可能需要通过配置 allowlist。

## English

Compose Port Auditor is an offline Python CLI for Docker Compose preflight checks. It scans Compose files, env files, and README run instructions for host port conflicts, broad public exposure, default credential patterns, missing health checks, risky volume mounts, unclear network configuration, unpinned image tags, and README port drift.

Install and run:

```bash
python -m pip install .
compose-port-auditor scan . --format json --output build/reports/compose-audit.json --check warning
```

The CLI supports `scan`, `init-config`, and `explain`. Reports are available as Markdown, JSON, and JUnit XML, making the tool suitable for local checks and CI gates.
