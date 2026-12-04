#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-18
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 웹서비스WebDAV비활성화
# @Description : WebDAV 모듈 비활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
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

apache_inspection_executable() {
    local command
    # Debian's wrapper loads its environment. RPM-based apachectl may only manage the service.
    for command in apache2ctl httpd apachectl; do
        command -v "$command" && return 0
    done
    return 1
}


inspect_evidence() {
    python3 - "$@" <<'PYTHON'
import http.client
import ipaddress
import re
import sys


class FinalHTTPResponse(http.client.HTTPResponse):
    def _read_status(self):
        # HTTPResponse normally consumes only 100 Continue before the final status.
        for _ in range(17):
            version, status, reason = super()._read_status()
            if not 100 <= status < 200 or status == 101:
                return version, status, reason
            headers = http.client.parse_headers(self.fp)
            if "Content-Length" in headers or "Transfer-Encoding" in headers:
                raise http.client.HTTPException("invalid informational response framing")
        raise http.client.HTTPException("too many informational responses")


def host_parts(name):
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name):
        return name, name.lower()
    literal = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    if not re.fullmatch(r"[A-Fa-f0-9:.]+", literal):
        raise ValueError("invalid virtual-host name")
    return f"[{literal}]", str(ipaddress.IPv6Address(literal))


def advertises_dav(host, port, path, loopback):
    authority_host, _ = host_parts(host)
    port = int(port)
    if not 1 <= port <= 65535 or not ipaddress.ip_address(loopback).is_loopback:
        raise ValueError("invalid loopback endpoint")
    if not re.fullmatch(r"/(?!/)[!-~]*", path) or "#" in path or "\\" in path:
        raise ValueError("invalid request path")
    connection = http.client.HTTPConnection(loopback, port, timeout=5)
    connection.response_class = FinalHTTPResponse
    try:
        connection.request("OPTIONS", path, headers={"Host": f"{authority_host}:{port}", "Connection": "close"})
        with connection.getresponse() as response:
            return 200 <= response.status < 300 and any(
                value.strip() for name, value in response.getheaders() if name.lower() == "dav"
            )
    finally:
        connection.close()


if __name__ == "__main__":
    try:
        if advertises_dav(*sys.argv[1:]):
            print("DAV")
    except (OSError, ValueError, http.client.HTTPException):
        pass
PYTHON
}

ITEM_ID="WEB-18"
ITEM_NAME="웹서비스WebDAV비활성화"
SEVERITY="상"

GUIDELINE_PURPOSE="WebDAV 서비스를 비활성화하여,WebDAV에서 발견되는 다수의 인증 우회 취약점을 제거하고자함"
GUIDELINE_THREAT="WebDAV가 활성화되어 있는 경우 웹 서비스에 악의적으로 작성된 요청을 이용하여 인증을 우회함으로써 비밀번호로 보호된 WebDAV의 자원에 접근 (디렉터리 열람, 파일 다운로드 등)이 가능하며, WebDAV에 의해 호출된 일부 구성 요소에 매개 변수를 정확하게 점검하지 않는 결함이 존재하여, 이로 인해 버퍼 오버 런이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WebDAV 서비스를 비활성화하고 있는 경우"
GUIDELINE_CRITERIA_BAD="WebDAV 서비스를 활성화하고 있는 경우"
GUIDELINE_REMEDIATION="WebDAV 서비스 비활성화 설정"

result="MANUAL"
status="수동진단"
summary="Apache의 활성 설정과 대상 경로의 WebDAV 적용 여부를 확인하세요."
evidence=""
config="${CIIP_APACHE_CONFIG:-}"
options=(-M)
if [[ -n "$config" ]]; then
    if [[ "$config" == /* && -f "$config" && -r "$config" ]]; then
        options+=(-f "$config")
    else
        options=()
    fi
fi

if (( ${#options[@]} )); then
    executable="$(apache_inspection_executable)" || executable=""
    if [[ -n "$executable" ]] &&
        modules="$(LC_ALL=C "$executable" "${options[@]}" 2>/dev/null)" &&
        grep -Eq '^Loaded Modules:[[:blank:]]*$' <<< "$modules" &&
        grep -Eq '^[[:blank:]]+core_module[[:blank:]]+\(static\)' <<< "$modules"; then
        if grep -Eq '^[[:blank:]]+dav_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="dav_module 로드됨"
            summary="포함 설정과 대상 경로의 유효 DAV 설정을 확인하세요."
        elif grep -Eq '^[[:blank:]]+proxy_module[[:blank:]]+\((static|shared)\)' <<< "$modules"; then
            evidence="dav_module 미로드, proxy_module 로드됨"
            summary="프록시 경로와 백엔드의 WebDAV 적용 여부를 확인하세요."
        else
            result="GOOD"
            status="양호"
            evidence="dav_module 미로드"
            summary="조회한 Apache 설정에서 WebDAV 모듈이 로드되지 않습니다."
        fi
    fi
fi

# A positive local response also covers WebDAV exposed by a routed backend.
if [[ -n "${CIIP_APACHE_DAV_HOST:-}" && -n "${CIIP_APACHE_DAV_PATH:-}" ]] &&
    response="$(inspect_evidence "$CIIP_APACHE_DAV_HOST" \
        "${CIIP_APACHE_DAV_PORT:-80}" "$CIIP_APACHE_DAV_PATH" "${CIIP_HTTP_LOOPBACK:-127.0.0.1}" 2>/dev/null)"; then
    if [[ "$response" == DAV ]]; then
        result="VULNERABLE"
        status="취약"
        evidence="HTTP OPTIONS 응답에서 DAV 헤더 확인"
        summary="선택한 로컬 경로에서 WebDAV가 활성화되어 있습니다."
    fi
fi

save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "Apache module inventory and local HTTP OPTIONS" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
