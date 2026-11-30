# Sample Java Hardened Service

This sample application demonstrates pipeline compatibility for **Java**:
- Port: `8081` (detected from Dockerfile `EXPOSE 8081`)
- Security: Non-root UID/GID `10003:10003`
- Lockfile: `pom.xml`
- Probes: `GET /health`

## Variants
- `src/main/java/App.java`: GREEN (clean, passes SAST and SCA)
- `src/main/java/App.red.java.fixture`: RED (contains `Runtime.getRuntime().exec(...)`, triggers rule `java-runtime-exec`)
