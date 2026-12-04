#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-21
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : HTTP리디렉션
# @Description : HTTP에서 HTTPS로의 리디렉션 설정 여부 점검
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

diagnose_http_redirect() {
    local host="${CIIP_HTTP_HOST:-}" port="${CIIP_HTTP_PORT:-80}"
    local path="${CIIP_HTTP_PATH:-/}" expected_host="${CIIP_HTTPS_HOST:-$host}"
    local expected_port="${CIIP_HTTPS_PORT:-443}" loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
    local result="MANUAL" status="수동진단" response_code scan evidence=""
    local summary="대상 가상 호스트와 루프백 리스너의 주소 및 포트를 확인하세요."

    if [[ -n "$host" ]] &&
        scan="$(inspect_http_redirect_check "$host" "$port" \
            "$path" "$expected_host" "$expected_port" "$loopback" 2>/dev/null)"; then
        read -r result response_code <<< "$scan"
        if [[ "$response_code" != 0 ]]; then
            evidence="HTTP 응답 코드 ${response_code}"
        fi
        case "$result" in
            GOOD)
                status="양호"
                summary="선택한 HTTP 경로에서 지정된 HTTPS 출처로 리디렉션합니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="선택한 HTTP 경로가 지정된 HTTPS 출처로 리디렉션하지 않습니다."
                ;;
            MANUAL)
                summary="선택한 HTTP 경로에서 HTTPS 리디렉션 여부를 확인할 응답을 얻지 못했습니다."
                ;;
        esac
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "local HTTP response and Location inspection" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
        "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}



inspect_http_redirect_check() {
    python3 - "$@" <<'PYTHON'
from urllib.parse import urlsplit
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


REDIRECT_CODES = {301, 302, 303, 307, 308}


def redirect_result(host, port, path, expected_host, expected_port, loopback):
    request_host, _ = host_parts(host)
    _, approved_host = host_parts(expected_host)
    port, expected_port = int(port), int(expected_port)
    if not 1 <= port <= 65535 or not 1 <= expected_port <= 65535:
        raise ValueError("invalid port")
    if not ipaddress.ip_address(loopback).is_loopback:
        raise ValueError("listener address must be loopback")
    if not path.startswith("/") or path.startswith("//") or not re.fullmatch(r"[!-~]+", path):
        raise ValueError("invalid request path")
    if "#" in path or "\\" in path:
        raise ValueError("invalid request path")

    authority = request_host if port == 80 else f"{request_host}:{port}"
    connection = http.client.HTTPConnection(loopback, port, timeout=5)
    connection.response_class = FinalHTTPResponse
    try:
        connection.request("GET", path, headers={"Host": authority, "Connection": "close"})
        reply = connection.getresponse()
        status = reply.status
        locations = [value for key, value in reply.getheaders() if key.lower() == "location"]
    finally:
        connection.close()

    if status in REDIRECT_CODES and len(locations) == 1:
        location = locations[0]
        if not re.fullmatch(r"[!-~]+", location) or "\\" in location:
            return "MANUAL", status
        try:
            target = urlsplit(location)
            redirect_port = 443 if target.port is None else target.port
            target_host = target.hostname
            target_authority = target.netloc.rsplit("@", 1)[-1]
            if "[" in target_authority or "]" in target_authority:
                if not re.fullmatch(r"\[[A-Fa-f0-9:.]+\](?::[0-9]+)?", target_authority):
                    return "MANUAL", status
                target_host = str(ipaddress.IPv6Address(target_host))
        except ValueError:
            return "MANUAL", status
        if (target.scheme == "https" and target_host == approved_host
                and redirect_port == expected_port
                and target.username is None and target.password is None):
            return "GOOD", status
        return "VULNERABLE", status
    if 200 <= status < 300 or (status in REDIRECT_CODES and not locations):
        return "VULNERABLE", status
    return "MANUAL", status


def main(args):
    try:
        verdict, status = redirect_result(*args)
    except (OSError, ValueError, http.client.HTTPException):
        verdict, status = "MANUAL", 0
    print(verdict, status)


if __name__ == "__main__":
    main(sys.argv[1:])
PYTHON
}

ITEM_ID="WEB-21"
ITEM_NAME="HTTP 리디렉션"
SEVERITY="중"
GUIDELINE_PURPOSE="HTTP 차단 및 HTTPS로 Redirection 활성화를 통해 평문으로 전송되는 데이터를 암호화하여 공격자의 데이터 스니핑에 대비하기 위함"
GUIDELINE_THREAT="HTTP 통신은 암호화 전송이 아닌 평문 전송을 하므로 공격자가 스니핑을 시도할 경우 관리자의 ID, 비밀번호가 노출되어 악의적 사용자가 관리자 계정을 탈취할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="HTTP 접근 시 HTTPSRedirection이 활성화된 경우"
GUIDELINE_CRITERIA_BAD="HTTP 접근 시 HTTPSRedirection이 비활성화된 경우"
GUIDELINE_REMEDIATION="HTTP Redirection 활성화 설정"

diagnose_http_redirect
