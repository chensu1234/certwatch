# certwatch 🔐

> SSL/TLS 证书过期监控与告警工具

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8.svg)](https://golang.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-green.svg)](https://golang.org/)

实时监控 SSL/TLS 证书过期时间，支持多主机、邮件/Slack/Webhook 告警，确保证书永不过期。

## ✨ 特性

- 🔍 **多主机监控** — 同时监控多个域名的 SSL 证书
- ⏰ **过期预警** — 支持自定义预警天数阈值
- 🔔 **多渠道告警** — 支持邮件、Slack Webhook、自定义 Webhook
- 📊 **彩色终端输出** — 清晰的彩色状态报表
- ⚙️ **灵活配置** — YAML 配置文件，支持命令行参数覆盖
- 🕐 **定时检测** — 支持后台守护模式持续监控
- 📝 **详细日志** — 记录每次检查结果和告警历史

## 🏃 快速开始

### 安装

**从源码编译：**

```bash
git clone https://github.com/chensu1234/certwatch.git
cd certwatch
go build -o bin/certwatch cmd/certwatch/main.go
```

**使用 Homebrew (macOS/Linux)：**

```bash
brew tap chensu1234/tap
brew install certwatch
```

### 配置

创建 `config/config.yaml`：

```yaml
# 监控的域名列表
targets:
  - host: example.com
    port: 443
    warning_days: 30    # 提前30天预警
    critical_days: 7   # 提前7天严重告警
  - host: api.example.com
    port: 443
    warning_days: 14
    critical_days: 3

# 告警配置
alerts:
  email:
    enabled: false
    smtp_host: smtp.gmail.com
    smtp_port: 587
    username: your-email@gmail.com
    password: your-app-password
    from: certwatch@example.com
    to:
      - admin@example.com
  slack:
    enabled: false
    webhook_url: https://hooks.slack.com/services/xxx/yyy/zzz
  webhook:
    enabled: false
    url: https://your-webhook-endpoint.com/alert
    method: POST

# 检查间隔 (秒)
check_interval: 3600

# 日志配置
log:
  level: info
  file: ./log/certwatch.log
```

### 使用

```bash
# 检查所有配置的证书
./bin/certwatch check

# 指定配置文件
./bin/certwatch check -c /path/to/config.yaml

# 以守护模式运行 (持续监控)
./bin/certwatch daemon -c /path/to/config.yaml

# 显示帮助
./bin/certwatch help
```

### 输出示例

```
🔐 CertWatch - SSL Certificate Monitor
======================================

✓ example.com:443
  ├─ Issuer:     Let's Encrypt Authority X3
  ├─ Subject:    example.com
  ├─ Valid From: 2024-01-01 00:00:00 +0000 UTC
  ├─ Valid Until: 2024-04-01 00:00:00 +0000 UTC
  └─ Days Left:  89 days (OK)

⚠️ api.example.com:443
  ├─ Issuer:     DigiCert Inc
  ├─ Subject:    api.example.com
  ├─ Valid From: 2024-01-01 00:00:00 +0000 UTC
  ├─ Valid Until: 2024-02-15 00:00:00 +0000 UTC
  └─ Days Left:  12 days (WARNING)

❌ expired.example.com:443
  ├─ Issuer:     GlobalSign nv-sa
  ├─ Subject:    expired.example.com
  ├─ Valid From: 2023-01-01 00:00:00 +0000 UTC
  ├─ Valid Until: 2024-01-01 00:00:00 +0000 UTC
  └─ Days Left:  -104 days (CRITICAL)
```

## ⚙️ 配置说明

### config.yaml 完整配置

| 配置项 | 类型 | 说明 | 默认值 |
|--------|------|------|--------|
| `targets` | array | 监控目标列表 | - |
| `targets[].host` | string | 主机名 | required |
| `targets[].port` | int | 端口号 | 443 |
| `targets[].warning_days` | int | 预警天数 | 30 |
| `targets[].critical_days` | int | 严重告警天数 | 7 |
| `alerts.email.enabled` | bool | 启用邮件告警 | false |
| `alerts.slack.enabled` | bool | 启用 Slack 告警 | false |
| `alerts.webhook.enabled` | bool | 启用 Webhook 告警 | false |
| `check_interval` | int | 检查间隔(秒) | 3600 |
| `log.level` | string | 日志级别 (debug/info/warn/error) | info |
| `log.file` | string | 日志文件路径 | ./log/certwatch.log |

## 📋 命令行选项

| 选项 | 说明 | 默认值 |
|------|------|--------|
| `-c, --config` | 配置文件路径 | ./config/config.yaml |
| `-i, --interval` | 检查间隔(秒) | 3600 |
| `-w, --warning` | 预警天数 | 30 |
| `-W, --critical` | 严重告警天数 | 7 |
| `--slack` | Slack Webhook URL | - |
| `--webhook` | 自定义 Webhook URL | - |
| `-o, --output` | 输出格式 (text/json) | text |
| `-h, --help` | 显示帮助 | - |
| `-v, --version` | 显示版本 | - |

## 📁 项目结构

```
certwatch/
├── cmd/
│   └── certwatch/
│       └── main.go           # 程序入口
├── internal/
│   ├── checker/
│   │   └── checker.go        # 证书检查核心逻辑
│   ├── alerter/
│   │   ├── alerter.go        # 告警接口抽象
│   │   ├── email.go          # 邮件告警
│   │   ├── slack.go          # Slack 告警
│   │   └── webhook.go        # 自定义 Webhook
│   └── config/
│       └── config.go         # 配置加载
├── config/
│   └── config.yaml           # 配置文件示例
├── log/
│   └── .gitkeep              # 日志目录占位
├── bin/                      # 编译输出目录
├── README.md
├── LICENSE
└── go.mod
```

## 🔔 告警渠道

### 邮件告警

配置 SMTP 信息后，证书状态异常时自动发送邮件通知。

### Slack 告警

```bash
certwatch check --slack "https://hooks.slack.com/services/xxx/yyy/zzz"
```

### Webhook 告警

支持自定义 Webhook，可对接任何告警系统（PagerDuty、钉钉、企业微信等）：

```bash
certwatch check --webhook "https://your-endpoint.com/alert"
```

Webhook POST 请求体：

```json
{
  "host": "example.com",
  "port": 443,
  "issuer": "Let's Encrypt Authority X3",
  "subject": "example.com",
  "valid_until": "2024-04-01T00:00:00Z",
  "days_left": 12,
  "status": "WARNING"
}
```

## 📝 CHANGELOG

### v1.0.0 (2024-03-19)

- ✨ 初始版本发布
- 🔍 支持多主机 SSL 证书监控
- 🔔 支持邮件、Slack、Webhook 告警
- 📊 支持 JSON 输出格式
- ⚙️ YAML 配置文件支持

### v1.1.0 (2024-06-15)

- 🐛 修复连接超时问题
- ✨ 添加守护模式支持
- 📝 改进日志格式
- 🔧 支持配置文件覆盖命令行参数

## 📄 许可证

MIT License - 详见 [LICENSE](LICENSE) 文件

## 👤 作者

Chen Su

## 🤝 贡献

欢迎提交 Issue 和 Pull Request！
