#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-04
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹서비스디렉터리리스팅방지설정
# @Description : 디렉터리 리스팅 기능 차단 여부 점검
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

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}


inspect_web_directory_index() {
    python3 - "$@" <<'PYTHON'
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit
import os
import re
import stat
import sys
import zlib


class IndexPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_title = False
        self.titles = []
        self.links = []
        self.has_base = False

    def handle_starttag(self, tag, attrs):
        if tag == "title":
            self.in_title = True
            self.titles.append("")
        elif tag == "a":
            links = [value for name, value in attrs if name == "href"]
            if len(links) == 1 and links[0]:
                self.links.append(links[0])
        elif tag == "base":
            self.has_base |= any(name == "href" for name, _ in attrs)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.titles[-1] += data

    def lists(self, filename, title_prefix):
        if self.has_base or len(self.titles) != 1:
            return False
        title = self.titles[0].strip()
        if not title.startswith(title_prefix):
            return False
        tomcat = title_prefix.endswith("[/")
        if tomcat and not title.endswith("]"):
            return False
        relative_directory = title[len(title_prefix):-1] if tomcat else title[len(title_prefix):]
        directory = "/" + relative_directory.strip("/")
        expected_link = directory.rstrip("/") + "/" + filename
        for link in self.links:
            if any(char.isspace() or ord(char) < 32 for char in link):
                continue
            try:
                target = urlsplit(link)
            except ValueError:
                continue
            if (target.scheme or target.netloc or target.query or target.fragment or link.startswith("//")
                    or re.search(r"%2f|%5c", target.path, re.IGNORECASE)):
                continue
            path = unquote(target.path)
            if "\\" in path or "//" in path or any(part in {".", ".."} for part in path.split("/")):
                continue
            if path == filename or path == expected_link:
                return True
            # Tomcat prefixes absolute links with the application context.
            if tomcat and path.startswith("/") and path.endswith(expected_link):
                return True
        return False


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


MAX_BYTES = 8 * 1024 * 1024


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


def capture_response(path, code):
    headers, raw_body, exposed, unknown = error_response_parts(read_config_bytes(path), code)
    return decode_body(headers, raw_body), exposed, unknown


def inspect(filename, responses, title_prefix="Index of /"):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", filename):
        return "MANUAL"
    for path in responses:
        try:
            body, _, _ = capture_response(path, "200")
        except (OSError, ValueError):
            continue
        page = IndexPage()
        page.feed(body)
        if page.lists(filename, title_prefix):
            return "VULNERABLE"
    return "MANUAL"


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--tomcat"]:
        print(inspect(args[1], args[2:], title_prefix="Directory Listing For [/"))
    else:
        print(inspect(args[0], args[1:]))
PYTHON
}

inspect_tomcat_web_descriptors() {
    python3 - "$@" <<'PYTHON'
import os
import stat
import sys
import xml.etree.ElementTree as ET


MAX_BYTES = 8 * 1024 * 1024


class NoDoctype(ET.TreeBuilder):
    def doctype(self, name, public_id, system_id):
        raise ValueError("DTD is not supported")


def read_descriptor_with_mode(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as handle:
        mode = os.fstat(handle.fileno()).st_mode
        if not stat.S_ISREG(mode):
            raise ValueError("not a regular descriptor")
        data = handle.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("descriptor exceeds supported size")
    return ET.fromstring(data, parser=ET.XMLParser(target=NoDoctype())), stat.S_IMODE(mode)


def read_descriptor(path):
    return read_descriptor_with_mode(path)[0]


DEFAULT_SERVLET = "org.apache.catalina.servlets.DefaultServlet"


CGI_SERVLET = "org.apache.catalina.servlets.CGIServlet"


def inspect(paths, mode, complete):
    checked = incomplete = enabled = 0
    default_names = {"default"}
    custom_default = False
    cgi_names = {"cgi"}
    mappings = set()
    listing_settings = []

    for path in paths:
        try:
            root = read_descriptor(path)
            if root.tag.rsplit("}", 1)[-1] not in {"web-app", "web-fragment"}:
                raise ValueError("unexpected descriptor root")
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1
            continue

        checked += 1
        namespace = root.tag[:-len(root.tag.rsplit("}", 1)[-1])]

        def field(element, name):
            return element.findtext(namespace + name, default="").strip()

        for servlet in root.findall(namespace + "servlet"):
            name = field(servlet, "servlet-name")
            servlet_class = field(servlet, "servlet-class")
            if name and servlet_class == DEFAULT_SERVLET:
                default_names.add(name)
            elif name == "default" and servlet_class:
                custom_default = True
            if name and servlet_class == CGI_SERVLET:
                cgi_names.add(name)
            for parameter in servlet.findall(namespace + "init-param"):
                if field(parameter, "param-name") == "listings":
                    listing_settings.append((name, field(parameter, "param-value").lower()))

        for mapping in root.findall(namespace + "servlet-mapping"):
            if field(mapping, "url-pattern"):
                mappings.add(field(mapping, "servlet-name"))

    if mode == "listings":
        disabled = 0
        for name, value in listing_settings:
            if name in default_names:
                enabled += value == "true"
                disabled += value == "false"
                incomplete += value not in {"true", "false"}
        if custom_default and any(name == "default" for name, _ in listing_settings):
            incomplete += 1
        if complete and enabled and not (disabled or incomplete):
            return "VULNERABLE", checked, enabled, incomplete
    elif mode == "mappings":
        return ("GOOD" if complete and checked and not incomplete and not mappings else "MANUAL",
                checked, len(mappings), incomplete)
    else:
        enabled = len(cgi_names & mappings)

    verdict = "GOOD" if complete and checked and not (enabled or incomplete) else "MANUAL"
    return verdict, checked, enabled, incomplete


if __name__ == "__main__":
    mode, scope, *paths = sys.argv[1:]
    print(*inspect(paths, mode, scope == "complete"))
PYTHON
}

ITEM_ID="WEB-04"
ITEM_NAME="웹서비스디렉터리리스팅방지설정"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스 팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스 팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

diagnose() {
    local scope="partial" base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    local diagnosis_result="MANUAL" status="수동진단" summary
    local checked=0 enabled=0 incomplete=0 output=""

    if [[ "${1:-}" == "--listing-response" ]]; then
        shift
        if (( $# >= 2 )) &&
            output="$(inspect_web_directory_index --tomcat "$@" 2>/dev/null)" &&
            [[ "$output" == "VULNERABLE" ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            summary="실제 디렉터리 응답에서 테스트 파일 목록이 노출됩니다."
        else
            summary="제출한 응답에서 테스트 파일 목록을 확인하지 못했습니다."
        fi
        save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" "$summary" "" \
            "Tomcat saved HTTP directory response" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
            "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
        verify_result_saved "$ITEM_ID"
        return
    fi

    if (( $# > 0 )); then
        scope="complete"
    elif [[ -n "${base}" ]]; then
        set -- "${base}/conf/web.xml"
    fi

    if command -v python3 >/dev/null 2>&1 &&
        output="$(inspect_tomcat_web_descriptors listings "${scope}" "$@")"; then
        read -r diagnosis_result checked enabled incomplete <<< "${output}"
    fi

    case "${diagnosis_result}" in
        GOOD)
            status="양호"
            summary="지정된 전체 배포 서술자에서 점검 대상 설정을 확인했습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="배포 서술자에 디렉터리 리스팅이 활성화되어 있습니다."
            ;;
        *)
            summary="설정 범위 또는 활성 설정의 적용 조건을 수동으로 확인하세요."
            ;;
    esac

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}"         "${summary}" "범위=${scope}; 확인=${checked}; 활성=${enabled}; 추가 확인=${incomplete}"         "Tomcat 배포 서술자 XML 검사" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}"         "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    verify_result_saved "${ITEM_ID}"
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
}

show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
check_disk_space
diagnose "$@"
