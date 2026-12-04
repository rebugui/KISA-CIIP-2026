#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-17
# ============================================================================
# [점검 항목 상세]
# @ID          : All
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 모든 DBMS 점검 스크립트 실행
# @Description : PostgreSQL DBMS 모든 점검 항목을 실행하는 스크립트 (Unix 형식)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
set -euo pipefail
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
TXT_FILE=""

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local available_mb=$(df -m . | tail -1 | awk '{print $4}')

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

init_runall_text_file() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"

    local hostname=$(get_hostname)
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/results/${date_suffix}"

    # 결과 디렉토리 생성
    mkdir -p "${result_dir}"

    # 텍스트 파일 경로 설정 (전역 변수)
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    TXT_FILE="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.txt"

    # 헤더 생성
    cat > "${TXT_FILE}" << EOF
==============================================================================
KISA-CIIP-2026 Vulnerability Assessment Scripts
Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
Version: 1.0.0
Last Updated: 2026-01-16
==============================================================================

=================================================================
KISA 취약점 진단 시스템 - 전체 항목 진단 결과
=================================================================

카테고리: ${category}
플랫폼: ${platform}
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
호스트네임: ${hostname}

-----------------------------------------------------------------
진단 통계
-----------------------------------------------------------------
EOF

    # TXT_FILE 전역 변수 설정 (호출자에게 반환)
    printf '%s' "${TXT_FILE}"
}

append_runall_text_result() {
    local json_obj="$1"
    local txt_file="$2"

    # JSON 필드 추출
    local item_id=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""
    local item_name=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_name":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    # inspection 객체에서 추출
    local summary=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"summary":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    local command=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"command":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""
    local command_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"command_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
    # \r\n 이스케이프 문자를 실제 줄바꿈으로 변환
    command_result=$(echo "$command_result" | sed 's/\\r\\n/\n/g; s/\\n/\n/g; s/\\r/\r/g')
    local final_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    # guideline 객체에서 추출 (단순화된 패턴)
    local guideline_purpose=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"purpose":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_threat=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"security_threat":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_criteria_good=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"judgment_criteria_good":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_criteria_bad=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"judgment_criteria_bad":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_remediation=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"remediation":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")

    # TXT 형식으로 append (PC run_all과 동일한 형식)
    cat >> "${txt_file}" << EOF

============================================================
[${item_id}]${item_name}
============================================================
[${item_id}-START]

${summary}

[현황]
1) 진단 확인
command: ${command}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF
}

create_runall_aggregated_results() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"
    local total_items="$4"
    shift 4

    local failed_ids=()
    if [[ "${1:-}" == "--failed-items" ]]; then
        shift
        while (( $# )) && [[ "$1" != "--" ]]; do
            [[ "$1" =~ ^U-[0-9]{2}$ ]] || return 1
            failed_ids+=("$1")
            shift
        done
        [[ "${1:-}" == "--" ]] || return 1
        shift
    fi

    local results_json_array=()

    # 실제로는 RESULTS_JSON의 각 항목에서 final_result를 확인하여 분류
    local good_items_array=()  # 양호 (GOOD)
    local vuln_items_array=()  # 취약 (VULNERABLE)
    local manual_items_array=() # 수동진단 (MANUAL)
    local na_items_array=()
    local error_items_array=()

    for json_obj in "$@"; do
        # JSON 파싱
        local item_id=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
        local final_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")

        results_json_array+=("$json_obj")

        # final_result에 따라 분류
        case "$final_result" in
            "GOOD")
                good_items_array+=("$item_id")
                ;;
            "VULNERABLE")
                vuln_items_array+=("$item_id")
                ;;
            "MANUAL")
                manual_items_array+=("$item_id")
                ;;
            "N/A")
                na_items_array+=("$item_id")
                ;;
            *)
                error_items_array+=("$item_id")
                ;;
        esac
    done

    local good_count=${#good_items_array[@]}
    local vuln_count=${#vuln_items_array[@]}
    local manual_count=${#manual_items_array[@]}
    local na_count=${#na_items_array[@]}
    local error_count=${#error_items_array[@]}
    local total_count=$((good_count + vuln_count + manual_count + na_count + error_count))
    if (( total_count < total_items )); then
        error_count=$((error_count + total_items - total_count))
    fi

    local hostname=$(get_hostname)
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/results/${date_suffix}"

    # 결과 디렉토리 생성
    mkdir -p "${result_dir}"

    # 통계를 텍스트 파일에 append
    if [ -n "${TXT_FILE:-}" ] && [ -f "${TXT_FILE}" ]; then
        local good_rate=0
        if [ "$total_items" -gt 0 ]; then
            good_rate=$(awk "BEGIN {printf \"%.1f\", ($good_count * 100.0) / $total_items}")
        fi

        # Bash before 4.4 treats direct expansion of empty arrays as unset under nounset.
        cat >> "${TXT_FILE}" << EOF

총 항목: ${total_items}
양호: ${good_count}
취약: ${vuln_count}
N/A: ${na_count}
진단 실패: ${error_count}
수동: ${manual_count}
양호율: ${good_rate}%

-----------------------------------------------------------------
양호 항목 (${good_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${good_items_array[@]+"${good_items_array[@]}"})

-----------------------------------------------------------------
취약 항목 (${vuln_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${vuln_items_array[@]+"${vuln_items_array[@]}"})

-----------------------------------------------------------------
수동 진단 항목 (${manual_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${manual_items_array[@]+"${manual_items_array[@]}"})

-----------------------------------------------------------------
해당 없음 항목 (${na_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${na_items_array[@]+"${na_items_array[@]}"})

-----------------------------------------------------------------
진단 실패 항목 (${error_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${error_items_array[@]+"${error_items_array[@]}"})

EOF
        # 텍스트 파일에 푸터 추가
        cat >> "${TXT_FILE}" << EOF

=================================================================
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
=================================================================
EOF
        echo "📄 통합 텍스트 결과 완료: ${TXT_FILE}"
    fi

    # JSON 통합 결과 생성
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    local json_file="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.json"

    # 최종 JSON 생성
    (
        echo "{"
        echo "  \"category\": \"${category}\","
        echo "  \"platform\": \"${platform}\","
        echo '  "runtime": "sh",'
        echo "  \"total_items\": ${total_items},"
        echo "  \"good_items\": ${good_count},"
        echo "  \"vulnerable_items\": ${vuln_count},"
        echo "  \"manual_items\": ${manual_count},"
        echo "  \"not_applicable_items\": ${na_count},"
        echo "  \"error_items\": ${error_count},"
        echo "  \"timestamp\": \"$(result_timestamp)\","
        echo "  \"hostname\": \"${hostname}\","
        if (( ${#failed_ids[@]} )); then
            echo '  "execution_errors": ['
            local index
            for ((index=0; index<${#failed_ids[@]}; index++)); do
                (( index == 0 )) || printf ',\n'
                printf '    {"item_id":"%s","reason":"check failed or returned no valid result"}' "${failed_ids[index]}"
            done
            printf '\n  ],\n'
        fi
        echo "  \"items\": ["
        local first=true
        for json_obj in ${results_json_array[@]+"${results_json_array[@]}"}; do
            if [ "$first" = true ]; then
                first=false
            else
                echo ","
            fi
            printf '%s\n' "$json_obj" | sed 's/^/    /'
        done
        echo ""
        echo "  ]"
        echo "}"
    ) > "${json_file}"

    echo "📊 통합 JSON 결과 저장: ${json_file}"
}
PLATFORM="PostgreSQL"
CATEGORY="DBMS"
umask 077

runner_category="DBMS"
mode="DBMS_RUNALL_MODE"
item_prefix="D"

DIAGNOSIS_ITEMS=()
for number in {1..26}; do
    DIAGNOSIS_ITEMS+=("$(printf '%s-%02d' "$item_prefix" "$number")")
done

# ============================================================================
# 전체 진단 설정
# ============================================================================
TOTAL_ITEMS=26

# 결과 저장 배열
declare -a RESULTS_JSON=()
declare -a FAILED_ITEMS=()
declare -a PASSED_ITEMS=()

# ============================================================================
# 진단 실행 함수 (Unix run_all 패턴)
# ============================================================================

# 단일 항목 진단 실행
run_single_check() {
    local item_id="$1"
    local script_file="${SCRIPT_DIR}/${item_id//-/}_check.sh"
    local tmp_output=$(mktemp)

    # 스크립트 파일 존재 확인
    if [ ! -f "$script_file" ]; then
        echo "[WARN] 스크립트 파일 없음: ${script_file}" >&2
        FAILED_ITEMS+=("$item_id")
        rm -f "$tmp_output"
        return 0
    fi

    # 진단 스크립트 실행 (출력 캡처)
    local start_time=$(date +%s)
    local exit_code=0

    # run_all 모드 설정 후 스크립트 실행
    env "$mode=1" bash "$script_file" > "$tmp_output" 2>&1 || exit_code=$?

    local end_time=$(date +%s)
    local duration=$((end_time - start_time))

    # 결과 JSON 파싱 (stdout 캡처에서 추출)
    local json_output=""
    local final_result=""
    local summary=""
    local item_name=""
    local reported_id=""

    # tmp_output에서 JSON 추출 (완전한 JSON 객체)
    # 중괄호 깊이를 추적하여 완전한 JSON 추출
    json_output=$(awk '
    BEGIN { obj=0; brace=0; in_json=0 }
    /^{/ {
        if (brace == 0) {
            obj = 1
            in_json = 1
        }
        brace++
    }
    /^}/ {
        brace--
        if (brace == 0 && obj) {
            print
            exit
        }
    }
    in_json { print }
    ' "$tmp_output")

    if [ -n "$json_output" ]; then
        # JSON 필드 추출
        item_name=$(echo "$json_output" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_name":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
        final_result=$(echo "$json_output" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")

        # inspection.summary 추출
        summary=$(echo "$json_output" 2>/dev/null | sed -nE 's/^[[:space:]]*"summary":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "진단 실패")

        reported_id=$(sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]+)".*/\1/p' <<< "$json_output")
    fi

    # 결과 확인
    if [[ $exit_code -eq 0 && "$reported_id" == "$item_id" &&
          "$final_result" =~ ^(GOOD|VULNERABLE|MANUAL|N/A)$ ]]; then
        RESULTS_JSON+=("$json_output")
        PASSED_ITEMS+=("$item_id")
    else
        FAILED_ITEMS+=("$item_id")
        json_output=""
        final_result="ERROR"
        summary="유효한 점검 결과를 받지 못했습니다."
        exit_code=1
    fi

    # PC 형식으로 CLI 출력 (간단한 요약만)
    echo "==================================================================="
    echo "진단 항목: ${item_id} (${current}/${TOTAL_ITEMS})"
    echo "==================================================================="
    echo "진단 항목: ${item_id} - ${item_name}"
    echo "${summary}"
    echo "  > 진단 완료: ${final_result}"
    echo ""

    # 텍스트 파일에 결과 append
    if [ -n "${json_output}" ] && [ -n "${TXT_FILE:-}" ]; then
        append_runall_text_result "$json_output" "$TXT_FILE"
    fi

    # 임시 파일 삭제
    rm -f "$tmp_output"

    return $exit_code
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    if [[ -n "${CIIP_RUN_ALL_ARGUMENTS:-}" ]]; then
        exec python3 - --allow-diagnostics "$SCRIPT_DIR" "$runner_category" "$PLATFORM" "${DIAGNOSIS_ITEMS[@]}" <<'PYTHON'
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
    fi

    echo ""
    echo "=============================================================================="
    echo "KISA-CIIP-2026 Vulnerability Assessment Scripts"
    echo "Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved."
    echo "Version: 1.0.0"
    echo "Last Updated: 2026-01-17"
    echo "=============================================================================="
    echo ""

    echo "==================================================================="
    echo "KISA 취약점 진단 시스템 - 전체 항목 일괄 진단"
    echo "==================================================================="
    echo "카테고리: ${CATEGORY}"
    echo "플랫폼: ${PLATFORM}"
    echo "진단 항목: ${DIAGNOSIS_ITEMS[*]}"
    echo "==================================================================="
    echo ""

    # 디스크 공간 확인
    check_disk_space

    # 텍스트 파일 초기화 (result_manager.sh 함수 사용)
    TXT_FILE=$(init_runall_text_file "${CATEGORY}" "${PLATFORM}" "${SCRIPT_DIR}")

    # 진단 시작 시간
    local start_time=$(date +%s)

    # 각 항목 진단 실행
    local current=0
    for item_id in "${DIAGNOSIS_ITEMS[@]}"; do
        current=$((current + 1))

        if run_single_check "$item_id"; then
            :
        else
            echo "[WARN] ${item_id} 진단 실패" >&2
        fi
    done

    # 진단 종료 시간
    local end_time=$(date +%s)
    local total_duration=$((end_time - start_time))

    echo ""
    echo "==================================================================="
    echo "전체 진단 완료"
    echo "==================================================================="
    echo "총 소요 시간: ${total_duration}초 ($((total_duration / 60))분)"
    echo "성공: ${#PASSED_ITEMS[@]}개"
    echo "실패: ${#FAILED_ITEMS[@]}개"
    echo "==================================================================="
    echo ""

    # 통합 결과 파일 생성 (result_manager.sh 함수 사용)
    create_runall_aggregated_results \
        "${CATEGORY}" \
        "${PLATFORM}" \
        "${SCRIPT_DIR}" \
        "${TOTAL_ITEMS}" \
        ${RESULTS_JSON[@]+"${RESULTS_JSON[@]}"}

    echo ""
    echo "[완료] 전체 진단 완료"
    echo ""

    (( ${#FAILED_ITEMS[@]} == 0 ))
}


if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
