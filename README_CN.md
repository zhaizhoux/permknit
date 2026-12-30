# permknit

> **零依赖跨编码 Agent 权限与沙箱策略审计器（`PM001`–`PM008`）及最小权限配置生成器 — 原生支持 Claude Code（`.claude/settings*.json`）、OpenAI Codex（`.codex/config.toml`）与 Cursor。**

在团队共享编码 Agent 配置文件时，极易误提交 `Bash(*)`、`bypassPermissions`、`danger-full-access`、`mcp__github__*` 或缺失 `.env`/`~/.ssh` 拒绝对策。`permknit` 离线毫秒级执行 8 项最小权限安全审计，支持 Table / JSON / **SARIF 2.1.0**（接入 GitHub Code Scanning），并可一键生成自检 100/100 的 `readonly` / `dev` / `ci` 加固配置。

## 核心特性

- **跨 Agent 统一审计**：自动识别 Claude Code JSON、Codex TOML 与 Cursor 权限/沙箱策略。
- **8 项高危权限规则（`PM001`–`PM008`）**：拦截通配 Shell 放行、危险/外泄命令、绕过沙箱或免确认模式、MCP 工具通配授权、敏感凭证路径暴露、allow/deny 冲突、不限域外网抓取与缺失 deny 基线。
- **最小权限模板生成器**：`permknit generate --target claude|codex --profile readonly|dev|ci` 一键生成即自检 100/100 满分配置。
- **零外部依赖**：纯 Go 1.22+ 标准库单二进制，内置 SARIF 2.1.0 输出与 `permknit demo` 离线演示。

## 快速开始

```bash
go install github.com/zhaizhoux/permknit/cmd/permknit@latest

# 运行内置离线演示（高危放行配置 vs 最小权限加固配置）
permknit demo

# 审计本地配置并输出 SARIF 2.1.0
permknit audit .claude/settings.json --format sarif
permknit generate --target codex --profile readonly > .codex/config.toml
```

## 开源协议

MIT License，详见 [LICENSE](LICENSE)。
