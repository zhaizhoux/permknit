# Contributing to permknit

Thank you for your interest in contributing to `permknit`!

## Guidelines

1. Keep the project **zero external dependencies** (Go 1.22+ standard library only).
2. Add unit tests for new agent policy parsers, security rules (`PM001`–`PM008`), or least-privilege generators.
3. Verify locally before opening a pull request:

```bash
gofmt -l .
go vet ./...
go test -count=1 -race -cover ./...
./scripts/smoke.sh
```
