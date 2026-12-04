#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-22
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 에러페이지관리
# @Description : 커스텀 에러 페이지 설정 여부 점검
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

inspect_web_error_pages() {
    python3 - "$@" <<'PYTHON'
import argparse
import os
import re
import stat
import zlib


STATUS = re.compile(r"HTTP/(?:1\.[01]|[23](?:\.0)?) ([1-5][0-9]{2})(?: [^\n]*)?")


HEADER = re.compile(r"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([^\n]*)")


VERSION_HEADERS = {"x-aspnet-version", "x-aspnetmvc-version", "x-runtime-version"}


SERVER_HEADERS = VERSION_HEADERS | {"server", "x-powered-by"}


DISCLOSURE = re.compile(
    r"/[vV]?\d|\b\d+(?:\.\d+)+\b|"
    r"\b(?:linux|windows|ubuntu|debian|centos|rhel|sunos|solaris|freebsd|aix|libc|x86_64|aarch64)\b",
    re.IGNORECASE,
)


RUNTIME = re.compile(r"\b(?:jeus|webtob|servlet|jsp|java|php|asp\.net)\b", re.IGNORECASE)


def inspect_header_block(block):
    status, *lines = block.split("\n")
    match = STATUS.fullmatch(status)
    if not match:
        raise ValueError("invalid status line")
    exposed = unknown = 0
    for line in lines:
        field = HEADER.fullmatch(line)
        if not field:
            raise ValueError("invalid header field")
        name, value = field[1].lower(), field[2].strip()
        if name not in SERVER_HEADERS or not value:
            continue
        if DISCLOSURE.search(value) or name in VERSION_HEADERS:
            exposed += 1
        elif name == "x-powered-by":
            if RUNTIME.search(value):
                exposed += 1
            else:
                unknown += 1
    return match[1], exposed, unknown


CONNECT_RESPONSE = re.compile(r"HTTP/1\.[01] 200 Connection established[ \t]*", re.IGNORECASE)


def error_response_parts(data, code):
    offset = exposed = unknown = 0
    boundary = re.compile(rb"\r?\n\r?\n")
    while True:
        separator = boundary.search(data, offset)
        if not separator:
            raise ValueError("response missing header boundary")
        encoding = "utf-8-sig" if offset == 0 else "utf-8"
        headers = data[offset:separator.start()].decode(encoding).replace("\r\n", "\n")
        if "\r" in headers:
            raise ValueError("malformed response headers")
        status, disclosed, unresolved = inspect_header_block(headers)
        is_connect = offset == 0 and CONNECT_RESPONSE.fullmatch(headers.partition("\n")[0])
        offset = separator.end()
        if is_connect:
            continue
        exposed += disclosed
        unknown += unresolved
        if not status.startswith("1") or status == "101":
            break
        if any(field.partition(":")[0].lower() in {"transfer-encoding", "content-length"}
               for field in headers.split("\n")[1:]):
            raise ValueError("unexpected framing in informational response")
    if status != code:
        raise ValueError("response status differs from expected code")
    return headers, data[offset:], exposed, unknown


def dechunk(raw_body):
    body = bytearray()
    offset = 0
    while True:
        end = raw_body.find(b"\r\n", offset, offset + 18)
        if end < 0 or not re.fullmatch(rb"[0-9A-Fa-f]+", raw_body[offset:end]):
            raise ValueError("unsupported chunk size line")
        size = int(raw_body[offset:end], 16)
        start = end + 2
        if not size:
            if raw_body[start:] != b"\r\n":
                raise ValueError("unsupported chunk trailer or extra data")
            return body
        end = start + size
        if raw_body[end:end + 2] != b"\r\n":
            raise ValueError("incomplete HTTP chunk")
        body.extend(raw_body[start:end])
        offset = end + 2


MAX_BYTES = 8 * 1024 * 1024


def decode_body(headers, raw_body):
    framing = {"content-length": [], "content-encoding": [], "transfer-encoding": []}
    for field in headers.split("\n")[1:]:
        name, _, value = field.partition(":")
        if name.lower() in framing:
            framing[name.lower()].append(value.strip().lower())
    lengths = framing["content-length"]
    transfer = framing["transfer-encoding"]
    encoding = framing["content-encoding"]
    if transfer and (transfer != ["chunked"] or lengths):
        raise ValueError("unsupported or ambiguous transfer framing")
    if encoding not in ([], ["identity"], ["gzip"]):
        raise ValueError("unsupported content encoding")
    if lengths and (len(lengths) != 1 or not re.fullmatch(r"[0-9]+", lengths[0])
                    or (lengths[0].lstrip("0") or "0") != str(len(raw_body))):
        raise ValueError("response body length differs from the declared length")
    if transfer:
        raw_body = dechunk(raw_body)
    if encoding == ["gzip"]:
        decoder = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        try:
            raw_body = decoder.decompress(raw_body, MAX_BYTES + 1)
        except zlib.error as error:
            raise ValueError("invalid gzip response") from error
        if len(raw_body) > MAX_BYTES or not decoder.eof or decoder.unused_data:
            raise ValueError("incomplete, oversized or concatenated gzip response")
    return raw_body.decode("utf-8").replace("\r\n", "\n")


def read_config_bytes(path):
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if not nofollow and os.path.islink(path):
        raise ValueError("symbolic links are not supported")
    flags = os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("not a regular configuration")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("configuration exceeds supported size")
    return data


NGINX_PACKAGED_ERROR_MARKERS = (
    "<h1>An error occurred.</h1>",
    "Sorry, the page you are looking for is currently unavailable.",
    "<em>Faithfully yours, nginx.</em>",
)


LEAK = re.compile(
    r"\b(?:JEUS|WebtoB|nginx|Apache(?: Tomcat)?|Microsoft-IIS)[/ v]+\d+(?:\.\d+)*\b"
    r"|\b(?:java|javax|jakarta|jeus)\.[\w.]+(?:Exception|Error)\b"
    r"|\bat [\w.$]+\([\w.$]+\.java:\d+\)"
    r"|\btraceback \(most recent call last\):",
    re.IGNORECASE,
)


NGINX_BUILTIN_ERROR = re.compile(
    r"\A<html>\s*<head><title>([45][0-9]{2} [^<\n]{1,100})</title></head>\s*"
    r"<body>\s*<center><h1>\1</h1></center>\s*<hr><center>nginx</center>\s*"
    r"</body>\s*</html>"
)


def exposes_server_details(body):
    return (
        bool(LEAK.search(body) or NGINX_BUILTIN_ERROR.match(body))
        or all(marker in body for marker in NGINX_PACKAGED_ERROR_MARKERS)
    )


def read_config(path):
    return read_config_bytes(path).decode("utf-8-sig")


def inspect(required, cases, defaults):
    seen = set()
    verified = set()
    failures = errors = 0
    for code, response, *template in [*cases, *defaults]:
        try:
            if code not in required or code in seen:
                raise ValueError("unexpected or duplicate status")
            seen.add(code)
            headers, raw_body, exposed, unknown = error_response_parts(read_config_bytes(response), code)
            if exposed:
                failures += 1
                continue
            body = decode_body(headers, raw_body)
            if exposes_server_details(body) or not template:
                failures += 1
                continue
            approved = read_config(template[0]).replace("\r\n", "\n")
            if not unknown and approved and body == approved:
                verified.add(code)
            else:
                errors += 1
        except (OSError, ValueError):
            errors += 1
    errors += len(required - seen)
    if failures:
        verdict = "VULNERABLE"
    elif verified == required and not errors:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, len(required), len(verified), failures, errors)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--required", nargs="+", default=["404", "500"])
    parser.add_argument("--case", nargs=3, action="append", default=[], metavar=("CODE", "APPROVED", "RESPONSE"))
    parser.add_argument("--default", nargs=2, action="append", default=[], metavar=("CODE", "RESPONSE"))
    args = parser.parse_args()
    if not all(re.fullmatch(r"[45][0-9]{2}", code) for code in args.required):
        parser.error("expected 4xx or 5xx status codes")
    cases = [(code, response, approved) for code, approved, response in args.case]
    inspect(set(args.required), cases, args.default)
PYTHON
}

ITEM_ID="WEB-22"
ITEM_NAME="에러 페이지 관리"
GUIDELINE_PURPOSE="에러 페이지에서 웹 서버 버전 및 종류, OS 정보 등 웹 서버와 관련된 불필요한 정보 및 에러 코드를 통한 기술적 취약점이 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="에러 페이지에서 불필요한 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점 등을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함 필수 에러 코드에 대해 일원화된 에러 페이지로 관리하지 않는 경우 에러 코드를 통해 각종 정보 유추의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 에러 페이지가 별도로 지정된 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 에러 페이지가 별도로 지정되지 않거나 에러 발생 시 중요 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="필수 에러 코드에 대해 일원화된 에러 페이지 사용 및 에러 페이지 내 불필요 정보 노출 제한 설정"

# 리스너·가상 호스트·애플리케이션별로 실행합니다. 기본 점검 코드는 404와 500입니다.
# 실제 운영에서 필요한 코드 목록은 --required 403 404 500처럼 지정합니다.
# 승인된 오류 페이지 본문과 수집한 HTTP 응답(헤더 및 본문)을 비교합니다.
# 대상 Tomcat 웹 애플리케이션의 error-page 설정을 확인하고 --case CODE APPROVED RESPONSE를 반복합니다.
# 제품 기본 페이지가 반환되는 것으로 확인된 코드는 --default CODE RESPONSE로 지정합니다.
result="MANUAL"
status="수동진단"
summary="필수 오류 코드별 실제 응답과 승인된 공용 오류 페이지를 확인하세요."
evidence=""
if scan="$(inspect_web_error_pages "$@" 2>/dev/null)"; then
    read -r result required checked bad incomplete <<< "$scan"
    evidence="필수 오류 코드 ${required}개, 승인 내용 일치 ${checked}개, 기본 페이지 또는 정보 노출 ${bad}건, 추가 확인 ${incomplete}건"
    case "$result" in
        GOOD) status="양호"; summary="필수 오류 응답에서 승인된 페이지 내용을 확인했습니다." ;;
        VULNERABLE) status="취약"; summary="오류 응답에 제품 기본 페이지 또는 내부 정보 노출이 확인됐습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "saved HTTP error response review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
