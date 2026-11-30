# Sample Node.js Hardened Service

This sample application demonstrates pipeline compatibility for **Node.js (JavaScript)**:
- Port: `3000` (detected from Dockerfile `EXPOSE 3000`)
- Security: Non-root UID/GID `65532:65532`
- Lockfile: `package-lock.json`
- Probes: `GET /health`

## Variants
- `server.js`: GREEN (clean, passes SAST and SCA)
- `server.red.js.fixture`: RED (contains `eval(...)`, triggers rule `capstone-eval-like-construct`)
