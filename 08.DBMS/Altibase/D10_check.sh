#!/bin/bash
# KISA CIIP 2026 | Altibase | D-10 | 원격 접속 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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

RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

# Run-all 모드 확인 (다중 환경 변수 지원 - PowerShell 표준화)
# 향후 표준: UNIX_RUNALL_MODE 사용 권장
# 하위 호환성: 기존 환경 변수들도 지원 (WS/PC/DBMS_RUNALL_MODE)
is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

# Escape JSON string content while preserving UTF-8 and line boundaries.
escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

# JSON 내용만 생성 (T027 - mode check 없음)
generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

# 결과 파일 경로 생성 (T026)
# 사용법: create_result_file_path <item_id> [<script_dir>]
# script_dir이 없으면 SCRIPT_DIR 사용 (호환성 유지)
create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

# JSON 결과 생성 및 저장 (T027)
save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

# 텍스트 결과 생성 및 저장 (T028) - Appendix C 형식 준수
save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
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

    echo "${result_path}.txt"
}

# 이중 결과 생성 (JSON + Text)
save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

# 결과 파일 존재 확인 (FR-003: 생성 실패 시 exit 1)
verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

inspect_listener_policy() {
    python3 - "$@" <<'PYTHON'
import ipaddress
import os
import re
import stat
import sys


MAX_SIZE = 8 * 1024 * 1024


def read_lines(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("not a configuration file")
        data = handle.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise ValueError("configuration exceeds supported size")
    return [
        line.split("#", 1)[0].strip()
        for line in data.decode("utf-8-sig").splitlines()
    ]


def properties(path):
    parsed = {}
    for line in read_lines(path):
        if not line:
            continue
        key, separator, value = line.partition("=")
        key = key.strip().upper()
        if not separator or not re.fullmatch(r"[A-Z0-9_]+", key) or key.startswith("INCLUDE"):
            raise ValueError("unsupported configuration line")
        value = value.strip()
        if value.startswith(('"', "'")):
            if len(value) < 2 or value[0] != value[-1]:
                raise ValueError("unterminated quoted value")
            value = value[1:-1]
        if key == "NET_CONN_IP_STACK" or key.startswith(("ACCESS_LIST", "LSNR_INVITED_IP", "LSNR_DENIED_IP")):
            parsed.setdefault(key, []).append(value)
    return parsed


def evaluate_altibase(settings, external, families):
    if set(settings) - {"ACCESS_LIST", "ACCESS_LIST_FILE"}:
        raise ValueError("unexpected Altibase access property")
    references = settings.get("ACCESS_LIST_FILE", [])
    if len(references) > 1 or bool(references and references[0]) != bool(external):
        raise ValueError("external ACL evidence is missing or ambiguous")
    if external and not references[0].startswith("/"):
        raise ValueError("Altibase ACL path must be absolute")
    entries = read_lines(external) if external else settings.get("ACCESS_LIST", [])
    entries = [entry for entry in entries if entry]
    if len(entries) > 1024:
        raise ValueError("too many ACL entries")

    rules = []
    for entry in entries:
        fields = [field.strip() for field in entry.split(",")]
        if len(fields) not in (3, 4) or fields[0].lower() not in {"permit", "deny"}:
            raise ValueError("unsupported ACL rule")
        if len(fields) == 4 and not re.fullmatch(r"[0-9]+", fields[3]):
            raise ValueError("unsupported ACL connection limit")
        operation, address, mask = fields[:3]
        network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
        # Altibase applies dotted masks as written. ipaddress also accepts inverse masks.
        if network.version == 4 and str(network.netmask) != mask:
            raise ValueError("Altibase IPv4 requires a dotted subnet mask")
        rules.append((operation.lower() == "permit", network))

    rule_order = os.environ.get("CIIP_ALTIBASE_ACCESS_RULE_ORDER", "")
    if rule_order not in {"", "first-match", "permit-priority"}:
        raise ValueError("unknown Altibase access rule order")
    ordered = evaluate_altibase_rules(rules, families)
    if rule_order == "first-match":
        return ordered, len(rules)
    prioritized = evaluate_altibase_rules(sorted(rules, key=lambda rule: not rule[0]), families)
    if rule_order == "permit-priority":
        return prioritized, len(rules)
    return (ordered if ordered == prioritized else "MANUAL"), len(rules)


def evaluate_altibase_rules(rules, families):
    # Addresses not matched by any rule are allowed.
    for version, bits in families:
        pending = [(0, (1 << bits) - 1)]
        denied = False
        effective_permits = []
        for permit, network in rules:
            if network.version != version:
                continue
            start, end = int(network.network_address), int(network.broadcast_address)
            remainder = []
            matched = False
            for low, high in pending:
                if high < start or low > end:
                    remainder.append((low, high))
                    continue
                matched = True
                denied |= not permit
                if low < start:
                    remainder.append((low, start - 1))
                if end < high:
                    remainder.append((end + 1, high))
            if permit and matched:
                effective_permits.append(network)
            pending = remainder
        # Collect the original ranges of reachable permit rules to identify
        # default-allow policies written as several ranges with deny exceptions.
        if not denied or pending or any(
            network.prefixlen == 0 for network in ipaddress.collapse_addresses(effective_permits)
        ):
            return "VULNERABLE"
    return "GOOD"


def main(scope, config, external=None):
    families = {"ipv4": [(4, 32)], "ipv6": [(6, 128)], "both": [(4, 32), (6, 128)]}
    try:
        settings = properties(config)
        stack = settings.pop("NET_CONN_IP_STACK", [])
        if stack:
            stack_scopes = {"0": "ipv4", "1": "both", "2": "ipv6"}
            if len(stack) != 1 or stack_scopes[stack[0]] != scope:
                raise ValueError("scope does not match Altibase NET_CONN_IP_STACK")
        verdict, count = evaluate_altibase(settings, external, families[scope])
    except (KeyError, OSError, ValueError):
        verdict, count = "MANUAL", 0
    print(verdict, count)


if __name__ == "__main__":
    main(*sys.argv[1:])
PYTHON
}

# Inspect a selected, approved copy of the active DB listener configuration.

diagnose_dbms_access_policy() {
    local result="MANUAL" status="수동진단" count evidence="" scan
    local summary="실행 중인 설정 사본과 리스너 주소 체계를 확인하세요."
    if [[ $# -ge 1 && $# -le 2 && "${CIIP_D10_ACTIVE_CONFIG:-0}" == 1 ]] &&
        scan="$(inspect_listener_policy "${CIIP_D10_ADDRESS_FAMILY:-}" "$@" 2>/dev/null)"; then
        read -r result count <<< "$scan"
        evidence="확인한 IP 규칙 ${count}개"
        case "$result" in
            GOOD)
                status="양호"
                summary="제공된 설정에서 지정 주소 범위에 대한 접속 제한을 확인했습니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="제공된 설정에서 지정 주소로만 접속을 제한하는 규칙이 적용되지 않습니다."
                ;;
            MANUAL)
                summary="설정 사본 또는 외부 목록으로 지정 주소만 허용되는지 확인할 수 없습니다."
                ;;
        esac
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only database access policy inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

diagnose_dbms_access_policy "$@"
