#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-18 | WebDAV 메서드 제한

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
import json
import math
import os
import re
import stat
import sys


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


def is_structured_config(path, text):
    return os.path.splitext(path)[1].lower() in {".json", ".yaml", ".yml"} or text.lstrip().startswith("{")


DEFAULT_ACCESS = "#default_server_access"


def access_reference(scope, inherited):
    common = scope.get("common_config", {})
    return common.get("access", inherited) if isinstance(common, dict) else None


def http_server_scopes(http):
    """Yield each unambiguous listener, with None for unresolved entries."""
    servers = http["http_servers"]
    if not isinstance(servers, list) or not servers:
        raise ValueError("no HTTP servers")
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    counts = Counter(name for name in names if isinstance(name, str) and name.strip())
    for server, name in zip(servers, names):
        yield server if isinstance(name, str) and counts[name] == 1 else None


def access_overrides(section):
    if isinstance(section, dict):
        for key, value in section.items():
            if key == "access":
                yield value
            else:
                yield from access_overrides(value)
    elif isinstance(section, list):
        for item in section:
            yield from access_overrides(item)


DAV_METHODS = {"PROPFIND", "PROPPATCH", "COPY", "MOVE", "MKCOL", "LOCK", "UNLOCK"}


WRITE_METHODS = {"PUT", "DELETE"}


DEFAULT_METHODS = "GET,POST,HEAD,OPTIONS"


HTTP_METHODS = DAV_METHODS | WRITE_METHODS | set(DEFAULT_METHODS.split(",")) | {"CONNECT", "TRACE", "PATCH"}


def access_policy(entry):
    if entry.get("policy") != "method_only":
        return "UNKNOWN"
    whitelist = "method_whitelist" in entry
    if whitelist == ("method_blacklist" in entry):
        return "UNKNOWN"
    methods = entry["method_whitelist" if whitelist else "method_blacklist"]
    if not isinstance(methods, list) or not methods or not all(
        isinstance(method, str) and method in HTTP_METHODS for method in methods
    ):
        return "UNKNOWN"
    allowed = set(methods) if whitelist else HTTP_METHODS - set(methods)
    if allowed & DAV_METHODS:
        return "ENABLED"
    if allowed & WRITE_METHODS:
        return "UNKNOWN"
    return "DISABLED"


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


def structured_methods(config):
    name = config["node"]["name"]
    if not isinstance(name, str) or not name.strip():
        raise ValueError("missing WebtoB node name")
    destination, service, directory = config["destination"], config["service"], config.get("directory", {})
    if not all(isinstance(section, dict) for section in (destination, service, directory)):
        return ["UNKNOWN"]
    if list(access_overrides(destination)):
        return ["UNKNOWN"]
    overrides = list(access_overrides(service)) + list(access_overrides(directory))

    entries = config.get("access", {}).get("access_list", [])
    if not isinstance(entries, list):
        raise ValueError("invalid WebtoB ACCESS list")
    policies = {}
    for entry in entries:
        name = entry["name"]
        if not isinstance(name, str) or not name.strip() or name in policies:
            raise ValueError("missing or duplicate WebtoB ACCESS policy name")
        policies[name] = access_policy(entry)
    policies.setdefault(DEFAULT_ACCESS, "DISABLED")

    http = config["server"]["http"]
    default = access_reference(http, DEFAULT_ACCESS)
    references = []
    for server in http_server_scopes(http):
        if server is None:
            references.append(None)
            continue
        try:
            vhosts = validated_vhosts(server)
        except (AttributeError, KeyError, TypeError, ValueError):
            references.append(None)
            continue
        reference = access_reference(server, default)
        references.append(reference)
        references.extend(access_reference(vhost, reference) for vhost in vhosts)
    methods = [
        policies.get(reference, "UNKNOWN") if isinstance(reference, str) else "UNKNOWN"
        for reference in references + overrides
    ]
    if overrides and any(method != "DISABLED" for method in methods):
        # A permissive rule in either layer requires verification of effective request routing.
        return ["UNKNOWN"]
    return methods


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


def classify(method):
    tokens = [token.strip().upper() for token in method.split(",")]
    if not all(token.removeprefix("-") in HTTP_METHODS for token in tokens):
        raise ValueError("unsupported method list")
    allowed = {token for token in tokens if not token.startswith("-")}
    denied = {token[1:] for token in tokens if token.startswith("-")}
    if allowed & denied:
        raise ValueError("conflicting method settings")
    if allowed & DAV_METHODS:
        return "ENABLED"
    if allowed & WRITE_METHODS:
        return "UNKNOWN"
    if not allowed:
        return "UNKNOWN"
    return "DISABLED"


LEGACY_HTTP_ACCESS_SECTIONS = ("*URI", "*EXT", "*DIRECTORY", "*REVERSE_PROXY_GROUP", "*REVERSE_PROXY")


def legacy_access_policy(policy):
    if "METHODEXCEPT" in policy:
        if "METHOD" in policy:
            return "UNKNOWN"
        excluded = {token.strip().upper() for token in policy["METHODEXCEPT"].split(",")}
        if not excluded <= HTTP_METHODS:
            return "UNKNOWN"
        allowed = HTTP_METHODS - excluded
        return classify(",".join(sorted(allowed))) if allowed else "DISABLED"
    return classify(policy["METHOD"]) if "METHOD" in policy else "ENABLED"


def legacy_methods(text):
    nodes = node_properties(text, {"METHOD"})
    hosts = node_properties(text, {"METHOD"}, "*VHOST", required=False)
    methods = [classify(node.get("METHOD", DEFAULT_METHODS)) for node in nodes]
    methods.extend(classify(host["METHOD"]) for host in hosts if "METHOD" in host)
    references = {
        row["ACCESSNAME"]
        for section in LEGACY_HTTP_ACCESS_SECTIONS
        for row in node_properties(text, {"ACCESSNAME"}, section, required=False)
        if "ACCESSNAME" in row
    }
    if not references:
        return methods

    policies = {}
    for row in node_properties(text, {"METHOD", "METHODEXCEPT"}, "*ACCESS",
                               required=False, include_name=True):
        name = row["_name"]
        if name in policies:
            raise ValueError("duplicate access policy")
        policies[name] = row
    for reference in references:
        policy = policies.get(reference)
        if policy is None or legacy_access_policy(policy) != "DISABLED":
            return ["UNKNOWN"]
    if any(method != "DISABLED" for method in methods):
        return ["UNKNOWN"]
    return methods


def inspect(paths):
    counts = dict.fromkeys(("DISABLED", "ENABLED", "UNKNOWN"), 0)
    for path in paths:
        try:
            text = read_config(path)
            if is_structured_config(path, text):
                methods = structured_methods(load_structured_config(path, text))
            else:
                methods = list(legacy_methods(text))
            for method in methods:
                counts[method] += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            counts["UNKNOWN"] += 1
    if counts["ENABLED"]:
        verdict = "VULNERABLE"
    elif counts["DISABLED"] and not counts["UNKNOWN"]:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, *counts.values())


if __name__ == "__main__":
    inspect(sys.argv[1:])
PYTHON
}

ITEM_ID="WEB-18"
ITEM_NAME="웹 서비스 WebDAV 비활성화"
GUIDELINE_PURPOSE="WebDAV 서비스를 비활성화하여,WebDAV에서 발견되는 다수의 인증 우회 취약점을 제거하고자함"
GUIDELINE_THREAT="WebDAV가 활성화되어 있는 경우 웹 서비스에 악의적으로 작성된 요청을 이용하여 인증을 우회함으로써 비밀번호로 보호된 WebDAV의 자원에 접근 (디렉터리 열람, 파일 다운로드 등)이 가능하며, WebDAV에 의해 호출된 일부 구성 요소에 매개 변수를 정확하게 점검하지 않는 결함이 존재하여, 이로 인해 버퍼 오버 런이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WebDAV 서비스를 비활성화하고 있는 경우"
GUIDELINE_CRITERIA_BAD="WebDAV 서비스를 활성화하고 있는 경우"
GUIDELINE_REMEDIATION="WebDAV 서비스 비활성화 설정"

# 운영 http.m 또는 JSON·YAML 설정 사본을 전달합니다. ACCESS 재정의가 있으면 모든 계층의 제한을 확인합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 노드와 가상 호스트의 WebDAV 허용 메서드 및 상위 서버 설정을 확인하세요."
evidence=""
if scan="$(inspect_evidence "$@" 2>/dev/null)"; then
    read -r result disabled enabled unknown <<< "$scan"
    evidence="WebDAV 미허용 ${disabled}개, WebDAV 메서드 허용 ${enabled}개, 확인 필요 ${unknown}개"
    case "$result" in
        GOOD) status="양호"; summary="제공된 WebtoB HTTP 설정에 WebDAV 메서드 허용이 없습니다." ;;
        VULNERABLE) status="취약"; summary="WebtoB 노드 또는 가상 호스트에 WebDAV 메서드 허용이 설정돼 있습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only WebtoB HTTP method review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
