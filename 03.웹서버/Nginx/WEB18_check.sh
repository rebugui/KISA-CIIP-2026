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
# @Platform    : Nginx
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

diagnose_nginx_feature() {
    local directive="$1" review="${2:-}"
    local counts enabled disabled partial response command_executed="nginx -T"
    local config_path="${CIIP_NGINX_CONFIG:-}"
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Nginx의 전체 구성과 include 파일을 확인할 수 없습니다. nginx -T를 실행할 수 있는 권한과 설정 경로를 확인하세요."

    if [[ -n "$config_path" && ( "$config_path" != /* || ! -f "$config_path" || ! -r "$config_path" ) ]]; then
        summary="CIIP_NGINX_CONFIG에 Nginx 서비스가 사용하는 읽을 수 있는 설정 파일의 절대 경로를 지정하세요."
    elif counts="$(scan_nginx_config "$directive")"; then
        if [[ "$directive" == disable_symlinks ]]; then
            read -r result enabled disabled partial <<< "$counts"
        else
            read -r enabled disabled partial <<< "$counts"
            evidence="$directive 활성화 ${enabled}건, 비활성화 ${disabled}건"
        fi
        if [[ "$directive" == disable_symlinks ]]; then
            evidence="링크 허용 설정 ${enabled}건, 전면 차단 지시자 ${disabled}건, 범위 제한 ${partial}건"
            case "$result" in
                GOOD) status="양호"; summary="HTTP 전역에 disable_symlinks on이 설정되어 있으며 완화 설정이 확인되지 않았습니다." ;;
                VULNERABLE) status="취약"; summary="심볼릭 링크를 허용하는 설정 또는 기본값이 적용되어 있습니다." ;;
                *) summary="서비스 경로별 disable_symlinks의 실제 적용 범위를 확인하세요." ;;
            esac
        elif [[ "$directive" == http_tls ]]; then
            evidence="TLS를 지정한 설정 ${enabled}건"
            if (( disabled )); then
                summary="HTTP 서비스의 TLS 설정 범위를 확인할 수 없습니다. 대상 리스너와 실제 TLS 연결을 확인하세요."
            elif (( enabled )); then
                result="GOOD" status="양호"
                summary="Nginx HTTP 구성에서 TLS가 활성화되어 있습니다."
            else
                result="VULNERABLE" status="취약"
                summary="Nginx HTTP 구성에서 TLS 활성화 설정을 찾지 못했습니다."
            fi
        elif [[ "$directive" == auth_basic ]]; then
            evidence="기본 인증 설정 ${enabled}건, 해제 ${disabled}건, 사용자 파일 설정 ${partial}건"
            summary="보호 대상 경로별 기본 인증 또는 다른 접근 정책과 실제 비인증 응답을 확인하세요."
        elif [[ "$directive" == cgi_gateway ]]; then
            evidence="CGI 계열 게이트웨이 전달 설정 ${enabled}건"
            if (( enabled )); then
                summary="CGI 계열 전달 설정이 있습니다. 실제 백엔드의 스크립트 실행 디렉터리와 허용 경로를 확인하세요."
            else
                result="GOOD" status="양호"
                summary="읽어들인 Nginx 구성에 CGI 계열 게이트웨이 전달 설정이 없습니다."
            fi
        elif [[ "$review" == review ]]; then
            evidence="$directive 지시자 ${enabled}건"
            if (( enabled )); then
                summary="$directive 지시자가 확인되었습니다. 각 설정이 업무에 필요한지 승인 내역과 대조하세요."
            else
                result="GOOD" status="양호"
                summary="읽어들인 Nginx 구성에서 $directive 지시자가 발견되지 않았습니다."
            fi
        elif (( enabled )); then
            result="VULNERABLE" status="취약"
            summary="Nginx 구성에서 $directive 지시자가 기능을 활성화하는 값으로 설정되어 있습니다."
        elif [[ ( "$directive" == dav_methods || "$directive" == autoindex || "$directive" == ssi ) &&
                "${partial:-0}" != 0 ]]; then
            evidence+=", 백엔드 전달 설정 ${partial}건"
            case "$directive" in
                autoindex) summary="프록시·게이트웨이 경로에서 백엔드가 제공하는 디렉터리 목록을 확인하세요." ;;
                dav_methods) summary="프록시·게이트웨이 경로에서 백엔드가 제공하는 WebDAV를 확인하세요." ;;
                ssi) summary="프록시·게이트웨이 경로에서 백엔드가 SSI를 처리하는지 확인하세요." ;;
            esac
        else
            result="GOOD" status="양호"
            summary="읽어들인 Nginx 구성에서 $directive 지시자로 기능을 활성화한 설정이 없습니다. 기본값은 off입니다."
        fi
    fi

    if [[ "$directive" == dav_methods && -n "${CIIP_NGINX_DAV_HOST:-}" && -n "${CIIP_NGINX_DAV_PATH:-}" ]]; then
        command_executed+="; 지정 루프백 경로의 HTTP OPTIONS"
        if response="$(inspect_http_dav_check "$CIIP_NGINX_DAV_HOST" \
            "${CIIP_NGINX_DAV_PORT:-80}" "$CIIP_NGINX_DAV_PATH" "${CIIP_HTTP_LOOPBACK:-127.0.0.1}" 2>/dev/null)" &&
            [[ "$response" == DAV ]]; then
            result="VULNERABLE" status="취약"
            summary="선택한 로컬 경로의 HTTP OPTIONS 응답에서 WebDAV가 확인됐습니다."
            evidence="HTTP OPTIONS 응답에서 DAV 헤더 확인"
        fi
    fi


    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "$command_executed" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


inspect_http_dav_check() {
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

inspect_nginx_feature_directives() {
    python3 /dev/fd/3 "$@" 3<<'PYTHON'
import re
import sys


CGI_GATEWAYS = {b"fastcgi_pass", b"scgi_pass", b"uwsgi_pass", b"cgi_pass"}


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


REVIEW_DIRECTIVES = {b"proxy_pass", b"alias"}


BACKEND_DIRECTIVES = CGI_GATEWAYS | {b"proxy_pass", b"grpc_pass"}


def inspect_dump(config, name):
    active_values = {
        b"autoindex": {b"on"},
        b"ssi": {b"on"},
        b"dav_methods": {b"put", b"delete", b"mkcol", b"copy", b"move"},
    }.get(name)
    review = name in REVIEW_DIRECTIVES or name == b"cgi_gateway"
    names = CGI_GATEWAYS if name == b"cgi_gateway" else {name}
    if active_values is None and not review:
        raise ValueError("unsupported directive")
    enabled = disabled = backends = 0
    check_backends = name in {b"autoindex", b"dav_methods", b"ssi"}
    for boundary, directive in statements(config):
        if check_backends and boundary == b";" and directive and directive[0] in BACKEND_DIRECTIVES:
            backends += 1
        if not directive or directive[0] not in names:
            continue
        values = [value.lower() for value in directive[1:]]
        if boundary != b";" or not values:
            raise ValueError("invalid directive")
        if review and len(values) == 1:
            enabled += 1
        elif active_values is None:
            raise ValueError("invalid directive value")
        elif values == [b"off"]:
            disabled += 1
        elif set(values) <= active_values and (name == b"dav_methods" or len(values) == 1):
            enabled += 1
        else:
            raise ValueError("invalid directive value")
    if check_backends:
        return enabled, disabled, backends
    return enabled, disabled


if __name__ == "__main__":
    try:
        config = sys.stdin.buffer.read()
        print(*inspect_dump(config, b'dav_methods'))
    except ValueError:
        sys.exit(1)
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

diagnose_nginx_feature dav_methods
