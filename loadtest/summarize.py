"""Summarise one loadtest/run.sh run and check its invariants (standard library only).

    python3 loadtest/summarize.py RESULTS_DIR

RESULTS_DIR holds what run.sh collected: locust_stats.csv, statuses.json and
timeline.csv (Locust), metrics-before.txt / metrics-after.txt (the API's Prometheus
endpoint, summed over workers), run.json (profile, fault, timings, budgets,
fake-provider counts), resources.csv (docker stats) and db.csv
(pg_stat_activity). Writes summary.md and summary.json there.

Exit status 1 when an invariant fails:
  * an unhandled exception, an HTTP 5xx other than a controlled 503, or a
    connection error reached a client;
  * a 503 in a run without an injected fault;
  * an AI call did not arrive at the fake provider (it went elsewhere);
  * more AI calls than the per-minute budget allows for the windows spanned;
  * the saturation profile produced no 429;
  * a request took longer than MAX_LATENCY_MS (default 35 s).
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

SAMPLE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+(\S+)$")


def read_metrics(path: Path) -> dict[tuple[str, str], float]:
    values: dict[tuple[str, str], float] = {}
    if not path.exists():
        return values
    for line in path.read_text(encoding="utf-8").splitlines():
        match = SAMPLE.match(line.strip())
        if match and match.group(1).startswith("phishguard_"):
            values[(match.group(1), match.group(2) or "")] = float(match.group(3))
    return values


def deltas(before: dict, after: dict, name: str) -> dict[str, float]:
    """Counter increase per label set for one metric (labels as a compact string)."""
    out: dict[str, float] = {}
    for (metric, labels), value in after.items():
        if metric == name:
            change = value - before.get((metric, labels), 0.0)
            if change:
                out[labels.strip("{}").replace('"', "") or "-"] = change
    return out


def total(changes: dict[str, float]) -> float:
    return sum(changes.values())


def read_locust(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def mib(text: str) -> float:
    match = re.match(r"([\d.]+)\s*([KMG]i?B|B)", text.strip())
    if not match:
        return 0.0
    number, unit = float(match.group(1)), match.group(2)
    return number * {"B": 1 / 1048576, "KiB": 1 / 1024, "KB": 1 / 1024, "MiB": 1, "MB": 1,
                     "GiB": 1024, "GB": 1024}.get(unit, 1)


def read_resources(path: Path) -> dict[str, dict[str, float]]:
    samples: dict[str, list[tuple[float, float]]] = defaultdict(list)
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.split(",")
            if len(parts) != 4:
                continue
            _, name, cpu, memory = parts
            service = re.sub(r"^phishguard-prod[-_]", "", name)
            service = re.sub(r"[-_]run[-_][0-9a-f]+$", "", service)
            service = re.sub(r"[-_]\d+$", "", service)
            try:
                samples[service].append((float(cpu.rstrip("%")), mib(memory.split("/")[0])))
            except ValueError:
                continue
    return {
        service: {
            "samples": len(values),
            "cpu_avg_percent": round(sum(c for c, _ in values) / len(values), 1),
            "cpu_max_percent": round(max(c for c, _ in values), 1),
            "memory_max_mib": round(max(m for _, m in values), 1),
        }
        for service, values in sorted(samples.items()) if values
    }


def read_db(path: Path) -> dict[str, int]:
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            parts = line.split("|")
            if len(parts) == 4 and all(p.strip().isdigit() for p in parts[1:]):
                rows.append([int(p) for p in parts[1:]])
    if not rows:
        return {}
    return {"samples": len(rows), "connections_max": max(r[0] for r in rows),
            "active_max": max(r[1] for r in rows), "idle_in_transaction_max": max(r[2] for r in rows)}


def read_timeline(path: Path) -> list[tuple[float, str, str, float]]:
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return [(float(r["time"]), r["name"], r["status"], float(r["ms"])) for r in csv.DictReader(handle)]


def is_error(code: str) -> bool:
    """A failure a client would notice: a connection error or a 5xx (429 is a limit doing its job)."""
    return code == "error" or code.startswith("5")


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))]


def minute_breakdown(timeline: list[tuple[float, str, str, float]], start: float) -> list[dict]:
    """Requests, latency and errors per minute of the run: where a ramp or spike starts to hurt."""
    minutes: dict[int, list[tuple[str, float]]] = defaultdict(list)
    for completed, _name, code, ms in timeline:
        minutes[int((completed - start) // 60)].append((code, ms))
    return [{"minute": m, "requests": len(rows), "rps": round(len(rows) / 60, 2),
             "p50_ms": round(percentile([ms for _, ms in rows], 0.50)),
             "p95_ms": round(percentile([ms for _, ms in rows], 0.95)),
             "errors": sum(1 for code, _ in rows if is_error(code))}
            for m, rows in sorted(minutes.items()) if m >= 0]


def fault_effects(timeline: list[tuple[float, str, str, float]], on: float, off: float) -> dict:
    """When clients noticed the fault and how long they kept noticing it after it ended."""
    after_on = [row for row in timeline if row[0] >= on]
    errors = [row for row in after_on if is_error(row[2])]
    db_successes = [row for row in timeline if row[0] >= off and row[2].startswith("2")
                    and row[1] not in ("GET /health/live",)]
    ready = [row for row in timeline if row[0] >= off and row[1] == "GET /health/ready" and row[2] == "200"]
    window = [row for row in timeline if on <= row[0] <= off]
    return {
        "fault_seconds": round(off - on, 1),
        "first_error_after_s": round(errors[0][0] - on, 1) if errors else None,
        "errors": len(errors),
        "errors_stopped_after_fault_end_s": round(max(0.0, errors[-1][0] - off), 1) if errors else 0.0,
        "first_success_after_fault_end_s": round(db_successes[0][0] - off, 1) if db_successes else None,
        "ready_again_after_fault_end_s": round(ready[0][0] - off, 1) if ready else None,
        "requests_during_fault": len(window),
        "slowest_during_fault_ms": round(max((row[3] for row in window), default=0.0)),
    }


def main() -> int:
    results = Path(sys.argv[1])
    run = json.loads((results / "run.json").read_text(encoding="utf-8"))
    stats = read_locust(results / "locust_stats.csv")
    statuses = json.loads((results / "statuses.json").read_text(encoding="utf-8")) \
        if (results / "statuses.json").exists() else {}
    before = read_metrics(results / "metrics-before.txt")
    after = read_metrics(results / "metrics-after.txt")
    max_latency_ms = float(os.environ.get("MAX_LATENCY_MS", "35000"))

    codes: dict[str, int] = defaultdict(int)
    for key, count in statuses.items():
        codes[key.rsplit(" ", 1)[1]] += count

    endpoints = []
    aggregate: dict[str, str] = {}
    for row in stats:
        if row["Name"] == "Aggregated":
            aggregate = row
            continue
        endpoints.append({
            "name": row["Name"], "requests": int(row["Request Count"]), "failures": int(row["Failure Count"]),
            "rps": round(float(row["Requests/s"]), 2), "p50_ms": row["50%"], "p95_ms": row["95%"],
            "p99_ms": row["99%"], "max_ms": round(float(row["Max Response Time"])),
        })

    timeline = read_timeline(results / "timeline.csv")
    errors_total = sum(n for code, n in codes.items() if is_error(code))
    requests_total = sum(codes.values())
    fault = (fault_effects(timeline, run["fault_on"], run["fault_off"])
             if run.get("fault_on") and run.get("fault_off") else None)

    ai_calls = deltas(before, after, "phishguard_ai_calls_total")
    fake_calls = run["fake_ai_after"] - run["fake_ai_before"]
    windows = run["end"] // 60 - run["start"] // 60 + 1
    per_minute = run["ai_max_calls_per_minute"]
    summary = {
        "profile": run["profile"], "fault": run["fault"], "duration_s": run["end"] - run["start"],
        "requests": int(aggregate.get("Request Count", 0)),
        "failures": int(aggregate.get("Failure Count", 0)),
        "rps": round(float(aggregate.get("Requests/s", 0) or 0), 2),
        "p50_ms": aggregate.get("50%"), "p95_ms": aggregate.get("95%"), "p99_ms": aggregate.get("99%"),
        "max_ms": round(float(aggregate.get("Max Response Time", 0) or 0)),
        "status_codes": dict(sorted(codes.items())),
        "error_rate_percent": round(100 * errors_total / requests_total, 2) if requests_total else 0.0,
        "per_minute": minute_breakdown(timeline, run["start"]),
        "fault_effects": fault,
        "endpoints": endpoints,
        "rate_limit_decisions": deltas(before, after, "phishguard_rate_limit_decisions_total"),
        "rate_limit_backend_errors": deltas(before, after, "phishguard_rate_limit_backend_errors_total"),
        "ai_calls": ai_calls,
        "ai_skipped": deltas(before, after, "phishguard_ai_skipped_total"),
        "ai_tokens": deltas(before, after, "phishguard_ai_tokens_total"),
        "fake_ai_requests": fake_calls,
        "ai_budget_per_minute": per_minute, "minute_windows_spanned": windows,
        "unhandled_exceptions": total(deltas(before, after, "phishguard_unhandled_exceptions_total")),
        "history_store_failures": total(deltas(before, after, "phishguard_history_store_failures_total")),
        "readiness": deltas(before, after, "phishguard_readiness_checks_total"),
        "resources": read_resources(results / "resources.csv"),
        "database": read_db(results / "db.csv"),
    }

    problems = []
    if summary["requests"] == 0:
        problems.append("no requests were made")
    if summary["unhandled_exceptions"]:
        problems.append(f"{summary['unhandled_exceptions']:.0f} unhandled exceptions")
    bad = {code: n for code, n in codes.items() if code == "error" or (code.startswith("5") and code != "503")}
    if bad:
        problems.append(f"uncontrolled failures reached clients: {bad}")
    if run["fault"] == "none" and codes.get("503"):
        problems.append(f"{codes['503']} responses were 503 without an injected fault")
    if total(ai_calls) != fake_calls:
        problems.append(f"the API counted {total(ai_calls):.0f} AI calls but the fake provider received {fake_calls}")
    if per_minute and fake_calls > per_minute * windows:
        problems.append(f"{fake_calls} AI calls exceed {per_minute}/min over {windows} minute windows")
    if run["profile"] == "saturation" and not codes.get("429"):
        problems.append("saturation produced no 429")
    if summary["max_ms"] > max_latency_ms:
        problems.append(f"slowest request {summary['max_ms']} ms > {max_latency_ms:.0f} ms")
    summary["problems"] = problems

    (results / "summary.json").write_text(json.dumps(summary, indent=1), encoding="utf-8")
    lines = [
        f"### Load test `{run['profile']}`, fault `{run['fault']}` ({summary['duration_s']} s)",
        "",
        f"{summary['requests']} requests, {summary['rps']} req/s, failures {summary['failures']}; "
        f"p50 {summary['p50_ms']} ms, p95 {summary['p95_ms']} ms, p99 {summary['p99_ms']} ms, "
        f"max {summary['max_ms']} ms. Status codes: {summary['status_codes']}.",
        "",
        "| Endpoint | Requests | Failures | req/s | p50 ms | p95 ms | p99 ms | max ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
        *(f"| {e['name']} | {e['requests']} | {e['failures']} | {e['rps']} | {e['p50_ms']} | {e['p95_ms']} | "
          f"{e['p99_ms']} | {e['max_ms']} |" for e in endpoints),
        "",
        f"- Error rate (5xx and connection errors; 429 excluded): {summary['error_rate_percent']} %",
        f"- Fault effects: {fault}" if fault else "- Fault effects: no timed fault",
        "",
        "| Minute | Requests | req/s | p50 ms | p95 ms | Errors |",
        "|---:|---:|---:|---:|---:|---:|",
        *(f"| {m['minute']} | {m['requests']} | {m['rps']} | {m['p50_ms']} | {m['p95_ms']} | {m['errors']} |"
          for m in summary["per_minute"]),
        "",
        f"- Rate-limit decisions: {summary['rate_limit_decisions']}; backend errors: "
        f"{summary['rate_limit_backend_errors'] or 'none'}",
        f"- AI calls: {ai_calls or 'none'} (fake provider received {fake_calls}; budget {per_minute}/min, "
        f"{windows} windows); skipped: {summary['ai_skipped'] or 'none'}; tokens: {summary['ai_tokens'] or 'none'}",
        f"- Unhandled exceptions: {summary['unhandled_exceptions']:.0f}; history store failures: "
        f"{summary['history_store_failures']:.0f}; readiness: {summary['readiness'] or 'none'}",
        f"- PostgreSQL (runtime role): {summary['database'] or 'not sampled'}",
        *(f"- {service}: CPU avg {r['cpu_avg_percent']}% / max {r['cpu_max_percent']}%, "
          f"memory max {r['memory_max_mib']} MiB ({r['samples']} samples)"
          for service, r in summary["resources"].items()),
        "",
        "Invariants: " + ("all held." if not problems else "FAILED: " + "; ".join(problems)),
    ]
    text = "\n".join(lines) + "\n"
    (results / "summary.md").write_text(text, encoding="utf-8")
    print(text)

    if os.environ.get("GITHUB_ACTIONS") == "true":
        title = f"load {run['profile']}/{run['fault']}"
        print(f"::notice title={title}::{summary['requests']} req, {summary['rps']} req/s, "
              f"p50/p95/p99 {summary['p50_ms']}/{summary['p95_ms']}/{summary['p99_ms']} ms, "
              f"max {summary['max_ms']} ms, codes {summary['status_codes']}")
        print(f"::notice title={title} AI and limits::AI calls {ai_calls or 'none'} = fake {fake_calls} "
              f"(budget {per_minute}/min x {windows}); skipped {summary['ai_skipped'] or 'none'}; "
              f"limits {summary['rate_limit_decisions']}; backend errors {summary['rate_limit_backend_errors'] or 'none'}")
        print(f"::notice title={title} endpoints::" + "; ".join(
            f"{e['name']} n={e['requests']} p50/p95/p99={e['p50_ms']}/{e['p95_ms']}/{e['p99_ms']} max={e['max_ms']}"
            for e in endpoints))
        print(f"::notice title={title} per minute::error rate {summary['error_rate_percent']} %; " + "; ".join(
            f"m{m['minute']} {m['rps']}/s p50 {m['p50_ms']} p95 {m['p95_ms']} err {m['errors']}"
            for m in summary["per_minute"]))
        if fault:
            print(f"::notice title={title} fault effects::{fault}")
        resources = "; ".join(f"{s} cpu avg {r['cpu_avg_percent']}% max {r['cpu_max_percent']}% mem {r['memory_max_mib']} MiB"
                              for s, r in summary["resources"].items())
        print(f"::notice title={title} resources::{resources or 'not sampled'}; db {summary['database'] or 'not sampled'}")
        for problem in problems:
            print(f"::error title={title}::{problem}")
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as handle:
                handle.write(text + "\n")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
