#!/bin/bash
set -euo pipefail
umask 077

# Optional CIIP_RUN_ALL_ARGUMENTS is a JSON object of item IDs to argument lists.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 - "$SCRIPT_DIR" WS WebtoB \
    WEB-04 WEB-05 WEB-06 WEB-07 WEB-08 WEB-09 WEB-10 WEB-11 \
    WEB-12 WEB-14 WEB-16 WEB-17 WEB-18 WEB-19 WEB-20 WEB-21 \
    WEB-22 WEB-24 WEB-25 WEB-26 <<'PYTHON'
"""Run a fixed platform roster and save the combined JSON and text reports."""

from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys


CHECK_TIMEOUT_SECONDS = 30
VERDICT_STATUSES = {"GOOD": "양호", "VULNERABLE": "취약", "MANUAL": "수동진단", "N/A": "N/A"}


def unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def reject_json_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def read_result(output, allow_diagnostics):
    decoder = json.JSONDecoder(
        object_pairs_hook=unique_json_object, parse_constant=reject_json_constant,
    )
    if not allow_diagnostics:
        return decoder.decode(output)
    record = None
    end = 0
    for start in re.finditer(r"(?m)^\{", output):
        if start.start() < end:
            continue
        try:
            candidate, end = decoder.raw_decode(output, start.start())
        except json.JSONDecodeError:
            continue
        if record is not None:
            raise ValueError("expected exactly one JSON object")
        record = candidate
    if record is None:
        raise ValueError("expected exactly one JSON object")
    return record


def run_item(directory, item_id, mode, arguments, allow_diagnostics=False):
    script = directory / (item_id.replace("-", "") + "_check.sh")
    if not script.is_file():
        return None, "missing script"
    try:
        with subprocess.Popen(
            ["bash", str(script), *arguments],
            cwd=directory,
            env={**os.environ, mode: "1"},
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            start_new_session=True,
        ) as process:
            try:
                output, _ = process.communicate(timeout=CHECK_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                return None, "timed out"
        if process.returncode:
            return None, f"exit status {process.returncode}"
        record = read_result(output, allow_diagnostics)
    except (OSError, ValueError):
        return None, "unable to read a JSON result"
    if not isinstance(record, dict) or record.get("item_id") != item_id:
        return None, "wrong or missing item_id"
    verdict = record.get("final_result")
    if not isinstance(verdict, str) or verdict not in VERDICT_STATUSES:
        return None, "invalid final_result"
    inspection = record.get("inspection")
    if not isinstance(inspection, dict) or inspection.get("status") != VERDICT_STATUSES[verdict]:
        return None, "inspection.status does not match final_result"
    return record, None


def run_all(directory, category, platform, item_ids, allow_diagnostics=False):
    mode = {"DBMS": "DBMS_RUNALL_MODE", "WS": "WS_RUNALL_MODE"}[category]
    arguments = {}
    argument_path = os.environ.get("CIIP_RUN_ALL_ARGUMENTS")
    if argument_path:
        try:
            arguments = json.loads(
                Path(argument_path).read_text(encoding="utf-8"),
                object_pairs_hook=unique_json_object,
            )
            if not isinstance(arguments, dict) or any(
                item not in item_ids or not isinstance(values, list) or
                any(not isinstance(value, str) or "\0" in value for value in values)
                for item, values in arguments.items()
            ):
                raise ValueError("invalid arguments")
        except (OSError, ValueError):
            print("Invalid CIIP_RUN_ALL_ARGUMENTS: use an object of item IDs to argument lists.", file=sys.stderr)
            return 1
    items, failures = [], []
    for item_id in item_ids:
        record, error = run_item(directory, item_id, mode, arguments.get(item_id, []), allow_diagnostics)
        if error:
            failures.append({"item_id": item_id, "reason": error})
        else:
            items.append(record)

    now = datetime.now().astimezone()
    hostname = socket.gethostname()
    counts = Counter(record["final_result"] for record in items)
    report = {
        "category": category,
        "platform": platform,
        "runtime": "sh",
        "total_items": len(item_ids),
        "good_items": counts["GOOD"],
        "vulnerable_items": counts["VULNERABLE"],
        "manual_items": counts["MANUAL"],
        "not_applicable_items": counts["N/A"],
        "error_items": len(failures),
        "timestamp": now.isoformat(timespec="seconds"),
        "hostname": hostname,
        "items": items,
        "execution_errors": failures,
    }
    if platform == "CUBRID":
        target = os.environ.get("CIIP_CUBRID_EVIDENCE_TARGET", "")
        if re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:@[A-Za-z0-9_.-]+)?", target):
            report["requested_account_evidence_target"] = target
    report_dir = directory / "results" / now.strftime("%Y%m%d")
    report_dir.mkdir(parents=True, exist_ok=True)
    host_label = re.sub(r"[^a-zA-Z0-9_.-]", "_", hostname)
    timestamp = now.strftime("%Y%m%d_%H%M%S_%f")
    base = report_dir / f"{host_label}_{category}_{platform}_all_results_{timestamp}"
    with Path(f"{base}.json").open("x", encoding="utf-8") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    with Path(f"{base}.txt").open("x", encoding="utf-8") as handle:
        print(f"{platform} 전체 진단 결과 ({len(items)}/{len(item_ids)})", file=handle)
        if "requested_account_evidence_target" in report:
            print("지정한 계정 증적 대상 DB:", report["requested_account_evidence_target"], file=handle)
        for item in items:
            inspection = item.get("inspection")
            summary = inspection.get("summary", "") if isinstance(inspection, dict) else ""
            print(f'{item["item_id"]} {item["final_result"]} {summary}', file=handle)
        for failure in failures:
            print(f'{failure["item_id"]} ERROR {failure["reason"]}', file=handle)
    print(f"{base}.json")
    return int(bool(failures))


if __name__ == "__main__":
    arguments = sys.argv[1:]
    allow_diagnostics = arguments[:1] == ["--allow-diagnostics"]
    directory, category, platform, *item_ids = arguments[allow_diagnostics:]
    raise SystemExit(run_all(Path(directory), category, platform, item_ids, allow_diagnostics))
PYTHON
