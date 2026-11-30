# Application Source Directory

This directory is the designated location for your application source code, dependency manifests, and container definitions.

## Getting Started

1. **Place your code here:** Replace the starter files in this directory with your microservice or application codebase.
2. **Configure `pipeline.config.yaml`:**
   ```yaml
   services:
     - name: my-service
       path: application
       dockerfile: application/Dockerfile
       health_path: /health
       image_repo: my-org/my-service
   ```
3. **Run Preflight & Resolver:**
   ```bash
   make resolve
   make doctor
   ```

## Container Hardening Requirements

To satisfy the pipeline's security baseline, your `Dockerfile` must enforce:
1. **Numeric Non-Root User:**
   - Must specify a numeric non-root user (e.g., `USER 65532:65532` or `USER 10001:10001`). Symbolic names like `USER node` are rejected by `ci/inspect-image-user.py`.
2. **Explicit Port Exposition:**
   - Must declare `EXPOSE <port>` in the final container stage so the configuration engine and manifest renderer can resolve the container port.
3. **Deterministic Dependency Lockfile:**
   - A lockfile must be committed alongside your manifest (`package-lock.json`, `requirements.txt`, `go.sum`, `pom.xml`, `packages.lock.json`, etc.) to guarantee reproducible SCA scans and SBOM generation.
4. **Health Check Endpoint:**
   - Implement an HTTP or TCP readiness endpoint (e.g., `/health`) matching `health_path` in `pipeline.config.yaml`.

## Multi-Language Reference Implementations

Looking for examples in other programming languages? See the [examples/](../examples) directory:
- [Node.js / Express](../examples/nodejs)
- [Python / FastAPI](../examples/python)
- [Go / net/http](../examples/go)
- [Java / Maven](../examples/java)
- [.NET 8.0 / C#](../examples/dotnet)
