# Runtime Security (Phase 8A — Tetragon `v1.7.1`)

This document describes the Phase 8A runtime security architecture mapped to [docs/threat-model.md](threat-model.md) (**T8 — Gate 10**).

---

## 1. Pinned Version & Compatibility Decision

- **Deployed & Pinned Version:** Cilium Tetragon **`v1.7.1`** (Helm chart `tetragon-1.7.1`, `hubble-export-stdout:v1.1.1`) running in the existing local `kind-runtime-security-lab` cluster (`kindest/node:v1.31.2`, WSL2 kernel `6.6.87.2-microsoft-standard-WSL2`).
- **Why `v1.7.1` instead of `v1.8.0`:** All required Phase 8A capabilities (`TracingPolicyNamespaced`, `podSelector`, `kprobes`, `sys_execve`, `fd_install`, `tcp_connect`, `NotDAddr` CIDR filtering, `Sigkill`, `Post`, and JSON `export-stdout` telemetry) were verified against the official `cilium/tetragon` `v1.7.1` CRD schema and are natively supported by the already-deployed release.
- **WSL2 Kernel Limitations:**
  - `lsmhooks` (BPF LSM) is **not active** on stock WSL2 (`/proc/cmdline` has no `lsm=...,bpf` parameter).
  - `Override` (`-EPERM`) on `kprobes` requires `CONFIG_BPF_KPROBE_OVERRIDE`, which is disabled in the WSL2 kernel.
  - Therefore, Phase 8A uses `kprobes` with `Sigkill` (for process termination) and `Post` (for telemetry).

---

## 2. Detection vs. Enforcement Boundaries

| Policy | Hook & Scope | Action | What It Does (and Does NOT Do) |
|---|---|---|---|
| [01-capstone-block-shell.yaml](../k8s/runtime/tetragon/01-capstone-block-shell.yaml) | `sys_execve` (`capstone` ns) | `Sigkill` | Terminates interactive shells (`/bin/sh`, `/bin/bash`, etc.). **Does NOT** claim complete container-escape prevention on its own; complements distroless images and PSS `restricted`. |
| [02-capstone-protect-sensitive-files.yaml](../k8s/runtime/tetragon/02-capstone-protect-sensitive-files.yaml) | `fd_install` (`capstone` ns) | `Sigkill` | Terminates processes opening `/etc/shadow`, `/etc/sudoers`, `/root/.ssh`, or K8s SA token paths. |
| [03-capstone-block-network-tools.yaml](../k8s/runtime/tetragon/03-capstone-block-network-tools.yaml) | `sys_execve` (`capstone` ns) | `Sigkill` | Terminates `nc`, `netcat`, `ncat`, `socat` execution. |
| [04-capstone-detect-egress-connect.yaml](../k8s/runtime/tetragon/04-capstone-detect-egress-connect.yaml) | `tcp_connect` + `NotDAddr` (`capstone` ns) | `Post` | **Detection-only** telemetry for outbound TCP outside RFC1918/loopback CIDRs. L3/L4 network blocking is enforced separately by [k8s/bootstrap/networkpolicy.yaml](../k8s/bootstrap/networkpolicy.yaml). |

All 4 policies use `TracingPolicyNamespaced` (`metadata.namespace: capstone`) with `podSelector` (`app.kubernetes.io/name in [capstone-app, capstone-runtime-red-test]`), ensuring zero impact on other namespaces.

---

## 3. Runtime Event Correlation (`ci/runtime-verify.py`)

[ci/runtime-verify.py](../ci/runtime-verify.py) parses Tetragon `export-stdout` JSON lines and correlates events strictly by:
- `namespace` (`process.pod.namespace`)
- `pod_prefix` (`process.pod.name`)
- `container` (`process.pod.container.name`)
- `policy` (`process_kprobe.policy_name`)
- `action` (`KPROBE_ACTION_SIGKILL`, `KPROBE_ACTION_POST`)
- `--since` / `--until` UTC time window

This prevents unrelated cluster `SIGKILL` events (e.g., from `dev`/`staging`/`prod` or stale runs) from being misreported as violations of `capstone-app`, and distinguishes expected RED negative-test events from unexpected GREEN violations.

---

## 4. Verification Scope (Phase 8A vs. Phase 8B)

| Environment | Status | Notes |
|---|---|---|
| **Phase 8A — Local `kind` (`kind-runtime-security-lab`, Tetragon `v1.7.1`)** | **PASS** | Verified via `tests/test_stage8_runtime.py` and `tests/red/run-runtime-test.ps1`. |
| **Phase 8B — Live Azure AKS (`az aks`)** | **NOT VERIFIED** | Requires live AKS cluster node deployment and live DefectDojo API credentials. |
