#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-11
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 웹서비스경로설정
# @Description : 웹 서비스 경로 설정 적절성 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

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

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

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

scan_nginx_config() {
    local directive="$1" config_path="${CIIP_NGINX_CONFIG:-}"
    local -a dump_args=(-T)
    if [[ -n "$config_path" ]]; then
        [[ "$config_path" == /* && -f "$config_path" && -r "$config_path" ]] || return 1
        dump_args+=(-c "$config_path")
    fi
    LC_ALL=C nginx "${dump_args[@]}" 2>/dev/null |
        inspect_nginx_feature_directives "$directive" 2>/dev/null
}

inspect_nginx_feature_directives() {
    python3 /dev/fd/3 "$@" 3<<'PYTHON'
import re
import sys


TOKEN = re.compile(
    rb"""(?P<ignored>\s+|\#[^\r\n]*)|(?P<boundary>[;{}])|"""
    rb"""(?P<word>"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|"""
    rb"""(?:\\[\s\S]|\$\{[^{}\s]+\}|[^\s;{}'"\\#])"""
    rb"""(?:\\[\s\S]|\$\{[^{}\s]+\}|[^\s;{}'"\\])*)"""
)


def statements(config):
    if not config.startswith(b"# configuration file "):
        raise ValueError("missing configuration dump")
    directive = []
    position = 0
    while position < len(config):
        token = TOKEN.match(config, position)
        if token is None:
            raise ValueError("unrecognized configuration token")
        position = token.end()
        if token.lastgroup == "word":
            value = token.group()
            if value.startswith((b'"', b"'")):
                value = value[1:-1]
            directive.append(value)
        elif token.lastgroup == "boundary":
            if directive or token.group() == b"}":
                yield token.group(), directive
            directive = []
    if directive:
        raise ValueError("unterminated directive")


def document_paths(config, include_aliases):
    names = {b"root", b"alias"} if include_aliases else {b"root"}
    paths = set()
    for boundary, directive in statements(config):
        if not directive or directive[0] not in names:
            continue
        if boundary != b";" or len(directive) != 2 or re.search(rb"[\x00-\x1f\x7f]", directive[1]):
            raise ValueError("unrecognized document path")
        paths.add((directive[0], directive[1]))
    return b"".join(
        (kind + b"\t" if include_aliases else b"") + path + b"\n"
        for kind, path in sorted(paths)
    )


if __name__ == "__main__":
    try:
        config = sys.stdin.buffer.read()
        sys.stdout.buffer.write(document_paths(config, False))
    except ValueError:
        sys.exit(1)
PYTHON
}

ITEM_ID="WEB-11"
ITEM_NAME="웹서비스경로설정"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

resolve_root() {
    [[ "$1" == /* && "$1" != *'$'* && ! "$1" =~ [[:cntrl:]] && -d "$1" ]] || return 1
    (cd -- "$1" && pwd -P)
}

diagnose() {
    local policy="${CIIP_NGINX_APPROVED_ROOTS:-}" path resolved allowed match config
    local explicit=$# valid_policy=0 checked=0 violations=0 unresolved=0
    local -a roots=("$@") approved=()
    local result="MANUAL" status="수동진단"
    local summary="가상 호스트별 실제 문서 루트와 기관의 승인 경로 목록을 확인하세요."

    if (( ! explicit )) && config="$(scan_nginx_config document_roots)"; then
        while IFS= read -r path; do
            [[ -z "$path" ]] || roots+=("$path")
        done <<< "$config"
    elif [[ -f "$policy" && -r "$policy" ]]; then
        valid_policy=1
        while IFS= read -r path || [[ -n "$path" ]]; do
            if resolved="$(resolve_root "$path")"; then
                approved+=("$resolved")
            else
                valid_policy=0
            fi
        done < "$policy"
    fi
    for path in ${roots[@]+"${roots[@]}"}; do
        if ! resolved="$(resolve_root "$path")"; then
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        case "$resolved" in
            /|/usr/share/nginx/html|/var/www/html)
                violations=$((violations + 1))
                continue
                ;;
        esac
        if (( explicit && valid_policy && ${#approved[@]} )); then
            match=0
            for allowed in "${approved[@]}"; do
                if [[ "$resolved" == "$allowed" ]]; then match=1; break; fi
            done
            if (( ! match )); then violations=$((violations + 1)); fi
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if (( violations )); then
        result="VULNERABLE" status="취약"
        summary="기본 문서 루트, 시스템 최상위 경로 또는 승인되지 않은 문서 루트가 확인되었습니다."
    elif (( explicit && checked && ! unresolved )); then
        result="GOOD" status="양호"
        summary="제공된 모든 문서 루트의 실제 경로가 기관 승인 목록과 일치합니다."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "확인한 문서 루트 ${checked}개, 기준 위반 ${violations}개, 확인 필요 ${unresolved}개" \
        "nginx -T and reviewed document roots" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
