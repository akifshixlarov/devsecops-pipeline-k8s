# Sample Go Hardened Service

This sample application demonstrates pipeline compatibility for **Go (Golang)**:
- Port: `8080` (detected from Dockerfile `EXPOSE 8080`)
- Security: Non-root UID/GID `10002:10002`
- Lockfile: `go.sum`
- Probes: `GET /health`

## Variants
- `main.go`: GREEN (clean, passes SAST and SCA)
- `main.red.go.fixture`: RED (contains `exec.Command(...)`, triggers rule `go-exec-command`)
