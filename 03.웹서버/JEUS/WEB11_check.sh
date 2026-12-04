#!/bin/bash
# KISA CIIP 2026 | JEUS | WEB-11 | 서비스 문서 루트 분리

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

inspect_evidence() {
    python3 - "$@" <<'PYTHON'
from collections import Counter
from pathlib import Path
import argparse
import json
import math
import os
import re
import stat


def effective_path(value, install):
    if not isinstance(value, str) or not value or any(char in value for char in "$%\x00"):
        raise ValueError("unresolved path")
    path = Path(value)
    if not path.is_absolute():
        if install is None:
            raise ValueError("missing installation root")
        path = install / path
    path = path.resolve(strict=True)
    if not path.is_dir():
        raise ValueError("not a directory")
    return path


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


def read_config(path):
    return read_config_bytes(path).decode("utf-8-sig")


def http_server_scopes(http):
    """Yield each unambiguous listener, with None for unresolved entries."""
    servers = http["http_servers"]
    if not isinstance(servers, list) or not servers:
        raise ValueError("no HTTP servers")
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    counts = Counter(name for name in names if isinstance(name, str) and name.strip())
    for server, name in zip(servers, names):
        yield server if isinstance(name, str) and counts[name] == 1 else None


def is_structured_config(path, text):
    return os.path.splitext(path)[1].lower() in {".json", ".yaml", ".yml"} or text.lstrip().startswith("{")


NODE_TOKENS = re.compile(
    r'''#[^\r\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\*[a-zA-Z_]+|[a-zA-Z0-9_.$/\-]+|[^\s]'''
)


LEGACY_SECTION_TOKEN = re.compile(r"\*[A-Za-z_]+")


def node_properties(text, keys, section="*NODE", required=True, include_name=False):
    tokens = [token for token in NODE_TOKENS.findall(text) if not token.startswith("#")]
    if not tokens or not LEGACY_SECTION_TOKEN.fullmatch(tokens[0]):
        raise ValueError("expected a WebtoB text configuration section")
    nodes = []
    node_names = set()
    in_node = False
    current = None
    i = 0
    while i < len(tokens):
        token = tokens[i]
        i += 1
        upper = token.upper()
        if upper == "*INCLUDE" or token in {'"', "'"}:
            raise ValueError("incomplete configuration")
        if upper.startswith("*"):
            if in_node and current is None:
                raise ValueError(f"empty configuration section {section}")
            in_node = upper == section
            current = None
        elif in_node and token != ",":
            if not re.fullmatch(r"[a-zA-Z0-9_.-]+", token):
                raise ValueError("unknown NODE syntax")
            if i < len(tokens) and tokens[i] == "=":
                if current is None or i + 1 == len(tokens):
                    raise ValueError("unexpected NODE assignment")
                value = tokens[i + 1]
                i += 2
                if value in {",", "=", '"', "'"} or value.startswith("*"):
                    raise ValueError("missing value")
                if upper in keys:
                    if upper in current:
                        raise ValueError("duplicate NODE property")
                    current[upper] = value.strip('"\'')
            else:
                if section == "*NODE":
                    if token in node_names:
                        raise ValueError("duplicate WebtoB NODE name")
                    node_names.add(token)
                current = {}
                if include_name:
                    current["_name"] = token
                nodes.append(current)
    if (in_node and current is None) or (required and not nodes):
        raise ValueError("required configuration section missing")
    return nodes


def is_yaml_path(path):
    return os.path.splitext(path)[1].lower() in {".yaml", ".yml"}


def finite_number(value):
    if not math.isfinite(value):
        raise ValueError("non-finite configuration number")
    return value


def unique_object(pairs):
    output = {}
    for key, value in pairs:
        if key in output:
            raise ValueError("duplicate configuration key")
        output[key] = value
    return output


def yaml_config(text):
    try:
        import yaml
    except ImportError as error:
        raise ValueError("YAML inspection requires PyYAML") from error

    class ConfigLoader(yaml.SafeLoader):
        def compose_node(self, parent, index):
            event = self.peek_event()
            if getattr(event, "anchor", None) or getattr(event, "tag", None):
                raise ValueError("YAML anchors, aliases and explicit tags require review")
            return super().compose_node(parent, index)

        def construct_mapping(self, node, deep=False):
            pairs = self.construct_pairs(node, deep=deep)
            if any(not isinstance(key, str) for key, _ in pairs):
                raise ValueError("expected string configuration keys")
            return unique_object(pairs)

    def json_boolean(loader, node):
        value = loader.construct_scalar(node)
        if value in {"true", "false"}:
            return value == "true"
        return value

    def yaml_float(loader, node):
        return finite_number(loader.construct_yaml_float(node))

    ConfigLoader.add_constructor("tag:yaml.org,2002:bool", json_boolean)
    ConfigLoader.add_constructor("tag:yaml.org,2002:float", yaml_float)
    try:
        return yaml.load(text, Loader=ConfigLoader)
    except yaml.YAMLError as error:
        raise ValueError("unsupported YAML configuration") from error


def reject_json_constant(value):
    raise ValueError(f"non-standard JSON constant: {value}")


def load_structured_config(path, text):
    if is_yaml_path(path):
        return yaml_config(text)
    return json.loads(
        text, object_pairs_hook=unique_object, parse_constant=reject_json_constant,
        parse_float=lambda number: finite_number(float(number)),
    )


def validated_vhosts(server):
    vhosts = server.get("vhosts", [])
    if not isinstance(vhosts, list):
        raise ValueError("invalid vhosts")
    vhost_names = set()
    host_names = set()
    for vhost in vhosts:
        name = vhost["name"]
        if not isinstance(name, str) or not name.strip() or name in vhost_names:
            raise ValueError("missing or duplicate virtual host name")
        vhost_names.add(name)
        addresses = vhost["host_name"]
        if not isinstance(addresses, list) or not addresses:
            raise ValueError("missing virtual host addresses")
        for address in addresses:
            if not isinstance(address, str) or not address.strip():
                raise ValueError("invalid virtual host address")
            canonical = address.strip().casefold()
            if canonical in host_names:
                raise ValueError("duplicate virtual host address")
            host_names.add(canonical)
    return vhosts


def configured_roots(path, product):
    text = read_config(path)
    if not is_structured_config(path, text):
        keys = {"DOCROOT"}
        nodes = node_properties(text, keys)
        hosts = node_properties(text, keys, "*VHOST", required=False)
        default = "docs" if product == "WebtoB" else None
        return [entry.get("DOCROOT", default) for entry in nodes] + [
            entry["DOCROOT"] for entry in hosts if "DOCROOT" in entry
        ]

    http = load_structured_config(path, text)["server"]["http"]
    # WebtoB 6 and 6.1 resolve the default document root under the installation.
    default = http.get("common_config", {}).get("doc_root", "docs")
    roots = []
    for server in http_server_scopes(http):
        if server is None:
            roots.append(None)
            continue
        try:
            server_root = server.get("common_config", {}).get("doc_root", default)
            host_roots = [
                vhost.get("common_config", {}).get("doc_root", server_root)
                for vhost in validated_vhosts(server)
            ]
        except (AttributeError, KeyError, TypeError, ValueError):
            roots.append(None)
            continue
        roots.append(server_root)
        roots.extend(host_roots)
    return roots


def inspect(configurations, install_root, approved_roots, product):
    checked = violations = incomplete = 0
    try:
        install = effective_path(install_root, None) if install_root else None
        approved = {effective_path(path, None) for path in approved_roots}
        blocked = (install / "docs").resolve() if install else None
    except (OSError, RuntimeError, ValueError):
        print("MANUAL 0 0 1")
        return

    for path in configurations:
        try:
            roots = configured_roots(path, product)
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            incomplete += 1
            continue
        for root in roots:
            try:
                effective = effective_path(root, install)
                checked += 1
                if effective == Path("/") or (blocked and effective.is_relative_to(blocked)):
                    violations += 1
                elif approved and install:
                    violations += effective not in approved
                else:
                    incomplete += 1
            except (OSError, RuntimeError, ValueError):
                incomplete += 1
    verdict = "VULNERABLE" if violations else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, violations, incomplete)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--product", choices=("JEUS", "WebtoB"), default="WebtoB")
    parser.add_argument("--install-root")
    parser.add_argument("--approved-root", action="append", default=[])
    parser.add_argument("configs", nargs="*")
    args = parser.parse_intermixed_args()
    install_root = args.install_root
    if install_root is None and args.product == "JEUS":
        install_root = os.environ.get("JEUS_WSDIR")
        if not install_root and os.environ.get("JEUS_HOME"):
            install_root = str(Path(os.environ["JEUS_HOME"]) / "webserver")
    elif install_root is None:
        candidates = {
            os.environ[name] for name in ("WEBTOB_HOME", "WEBTOB6_HOME_PATH", "WEBTOBDIR")
            if os.environ.get(name)
        }
        if len(candidates) > 1:
            print("MANUAL 0 0 1")
            raise SystemExit(0)
        install_root = next(iter(candidates), None)
    inspect(args.configs, install_root, args.approved_root, args.product)
PYTHON
}

ITEM_ID="WEB-11"
ITEM_NAME="웹 서비스 경로 설정"
GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

# 적용 중인 ws_engine.m과 설치 루트(--install-root PATH)를 지정합니다.
# 승인된 운영 DocumentRoot를 --approved-root PATH로 반복 지정합니다.
result="MANUAL"
status="수동진단"
summary="현재 서비스 설정, 설치 루트, 승인된 문서 루트 경로를 확인하세요."
evidence=""
if scan="$(inspect_evidence --product JEUS "$@" 2>/dev/null)"; then
    read -r result checked violations incomplete <<< "$scan"
    evidence="확인한 문서 루트 ${checked}개, 기본·미승인 경로 ${violations}개, 확인 필요 ${incomplete}개"
    case "$result" in
        GOOD) status="양호"; summary="제공된 설정의 문서 루트가 승인된 별도 경로로 지정되어 있습니다." ;;
        VULNERABLE) status="취약"; summary="문서 루트가 기본 경로 또는 승인되지 않은 경로로 지정되어 있습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only effective document root inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
