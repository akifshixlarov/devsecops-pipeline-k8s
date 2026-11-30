# Sample .NET Hardened Service

This sample application demonstrates pipeline compatibility for **.NET (C#)**:
- Port: `5000` (detected from Dockerfile `EXPOSE 5000`)
- Security: Non-root UID/GID `10004:10004`
- Lockfile: `packages.lock.json`
- Probes: `GET /health`

## Variants
- `Program.cs`: GREEN (clean, passes SAST and SCA)
- `Program.red.cs.fixture`: RED (contains `Process.Start(...)`, triggers rule `csharp-process-start`)
