#!/usr/bin/env python3
"""Correlate Tetragon export-stdout JSON events for Phase 8 runtime verification.

Filters events strictly by target namespace, pod, container, policy name, and
execution time window so unrelated cluster activity (or other namespaces like
dev/staging/prod) is never misclassified as a violation of the target workload.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def parse_iso8601(ts: str) -> datetime:
    """Parse RFC3339/ISO-8601 timestamps (including nanoseconds) into UTC datetime."""
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    if "." in cleaned:
        head, tail = cleaned.split(".", 1)
        tz_idx = max(tail.find("+"), tail.find("-"))
        if tz_idx != -1:
            frac = tail[:tz_idx][:6].ljust(6, "0")
            tz = tail[tz_idx:]
            cleaned = f"{head}.{frac}{tz}"
        else:
            cleaned = f"{head}.{tail[:6].ljust(6, '0')}+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class CorrelatedEvent:
    """Normalized Tetragon kprobe event correlated to a Kubernetes workload."""

    timestamp: str
    namespace: str
    pod: str
    container: str
    policy_name: str
    action: str
    function_name: str
    binary: str
    arguments: str


def extract_kprobe_event(raw_line: str) -> CorrelatedEvent | None:
    """Extract a normalized kprobe event from a single Tetragon JSON line."""
    line = raw_line.strip()
    if not line or not line.startswith("{"):
        return None
    try:
        obj: dict[str, Any] = json.loads(line)
    except json.JSONDecodeError:
        return None

    kprobe = obj.get("process_kprobe")
    if not isinstance(kprobe, dict):
        return None

    proc = kprobe.get("process") or {}
    pod = proc.get("pod") or {}
    container = pod.get("container") or {}
    ts = obj.get("time") or proc.get("start_time") or ""
    if not ts:
        return None

    return CorrelatedEvent(
        timestamp=ts,
        namespace=str(pod.get("namespace") or ""),
        pod=str(pod.get("name") or ""),
        container=str(container.get("name") or ""),
        policy_name=str(kprobe.get("policy_name") or ""),
        action=str(kprobe.get("action") or ""),
        function_name=str(kprobe.get("function_name") or ""),
        binary=str(proc.get("binary") or ""),
        arguments=str(proc.get("arguments") or ""),
    )


def correlate_events(
    lines: list[str],
    *,
    namespace: str,
    pod_prefix: str | None = None,
    container: str | None = None,
    policy: str | None = None,
    action: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    allow_unpopulated_early_kill: bool = False,
) -> list[CorrelatedEvent]:
    """Filter Tetragon JSON lines by namespace, pod, container, policy, action, and time window."""
    matched: list[CorrelatedEvent] = []
    for line in lines:
        ev = extract_kprobe_event(line)
        if ev is None:
            continue

        # Short-lived kubectl exec processes can trigger kprobes (or early sys_execve Sigkill)
        # before Tetragon's userspace process cache populates pod metadata (namespace == "").
        # Only match those when explicitly opted in AND scoped to a TracingPolicyNamespaced
        # owned by the target namespace.
        unpopulated_policy_match = (
            allow_unpopulated_early_kill
            and ev.namespace == ""
            and bool(policy)
            and ev.policy_name == policy
        )
        if not unpopulated_policy_match:
            if ev.namespace != namespace:
                continue
            if pod_prefix and not ev.pod.startswith(pod_prefix):
                continue
            if container and ev.container != container:
                continue

        if policy and ev.policy_name != policy:
            continue
        if action and ev.action != action:
            continue

        try:
            ev_dt = parse_iso8601(ev.timestamp)
        except ValueError:
            continue
        if since and ev_dt < since:
            continue
        if until and ev_dt > until:
            continue

        matched.append(ev)
    return matched


def to_defectdojo_generic(events: list[CorrelatedEvent]) -> dict[str, Any]:
    """Convert correlated runtime events into DefectDojo Generic Findings Import format."""
    findings = []
    for ev in events:
        is_kill = "SIGKILL" in ev.action.upper()
        findings.append(
            {
                "title": f"Tetragon Runtime Event: {ev.policy_name} ({ev.action})",
                "severity": "High" if is_kill else "Medium",
                "description": (
                    f"Policy `{ev.policy_name}` triggered `{ev.action}` on hook "
                    f"`{ev.function_name}` in namespace `{ev.namespace}`, pod `{ev.pod}`, "
                    f"container `{ev.container}` (binary: `{ev.binary} {ev.arguments}`)."
                ),
                "component_name": ev.pod,
                "date": ev.timestamp[:10],
                "static_finding": False,
                "dynamic_finding": True,
                "unique_id_from_tool": f"{ev.policy_name}:{ev.pod}:{ev.timestamp}",
            }
        )
    return {"findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description="Correlate Tetragon export-stdout JSON events.")
    parser.add_argument("--input", required=True, help="Path to Tetragon JSON lines file (or '-' for stdin)")
    parser.add_argument("--namespace", required=True, help="Target Kubernetes namespace")
    parser.add_argument("--pod-prefix", help="Target pod name or prefix")
    parser.add_argument("--container", help="Target container name")
    parser.add_argument("--policy", help="Filter by Tetragon TracingPolicy name")
    parser.add_argument("--action", help="Filter by action (e.g. KPROBE_ACTION_SIGKILL, KPROBE_ACTION_POST)")
    parser.add_argument("--since", help="Start of time window (ISO-8601 UTC)")
    parser.add_argument("--until", help="End of time window (ISO-8601 UTC)")
    parser.add_argument(
        "--expect-min",
        type=int,
        default=None,
        help="Fail (exit 1) if fewer than N correlated events match (for RED tests)",
    )
    parser.add_argument(
        "--expect-max",
        type=int,
        default=None,
        help="Fail (exit 1) if more than N correlated events match (for GREEN tests)",
    )
    parser.add_argument("--json-out", help="Write correlated events JSON summary to file")
    parser.add_argument("--defectdojo-out", help="Write DefectDojo Generic Findings JSON to file")
    parser.add_argument(
        "--allow-unpopulated-early-kill",
        action="store_true",
        help="Match early sys_execve Sigkill events where pod metadata is not yet populated",
    )
    args = parser.parse_args()

    if args.input == "-":
        lines = sys.stdin.read().splitlines()
    else:
        lines = Path(args.input).read_text(encoding="utf-8", errors="replace").splitlines()

    since_dt = parse_iso8601(args.since) if args.since else None
    until_dt = parse_iso8601(args.until) if args.until else None

    events = correlate_events(
        lines,
        namespace=args.namespace,
        pod_prefix=args.pod_prefix,
        container=args.container,
        policy=args.policy,
        action=args.action,
        since=since_dt,
        until=until_dt,
        allow_unpopulated_early_kill=args.allow_unpopulated_early_kill,
    )

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps([asdict(e) for e in events], indent=2),
            encoding="utf-8",
        )
    if args.defectdojo_out:
        Path(args.defectdojo_out).write_text(
            json.dumps(to_defectdojo_generic(events), indent=2),
            encoding="utf-8",
        )

    print(
        f"[runtime-verify] namespace={args.namespace} pod_prefix={args.pod_prefix or '*'} "
        f"policy={args.policy or '*'} action={args.action or '*'} -> matched={len(events)}"
    )

    if args.expect_min is not None and len(events) < args.expect_min:
        print(
            f"FAIL: expected at least {args.expect_min} correlated events, got {len(events)}",
            file=sys.stderr,
        )
        return 1
    if args.expect_max is not None and len(events) > args.expect_max:
        print(
            f"FAIL: expected at most {args.expect_max} correlated events, got {len(events)}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
