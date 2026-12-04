#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-20 | SSL/TLS 설정과 동작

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
import argparse
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import stat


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


def http_server_scopes(http):
    """Yield each unambiguous listener, with None for unresolved entries."""
    servers = http["http_servers"]
    if not isinstance(servers, list) or not servers:
        raise ValueError("no HTTP servers")
    names = [server.get("name") if isinstance(server, dict) else None for server in servers]
    counts = Counter(name for name in names if isinstance(name, str) and name.strip())
    for server, name in zip(servers, names):
        yield server if isinstance(name, str) and counts[name] == 1 else None


def loopback_listener_ports(addresses, loopback):
    if not isinstance(addresses, list) or not addresses:
        raise ValueError("missing TLS listen addresses")
    bindings = set()
    for value in addresses:
        match = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+|\[[0-9a-fA-F:.]+\]):([0-9]{1,5})", value.strip())
        if not match:
            raise ValueError("invalid TLS listen address")
        address = ipaddress.ip_address(match[1].strip("[]"))
        port = int(match[2])
        if not 1 <= port <= 65535 or (address, port) in bindings:
            raise ValueError("invalid or duplicate TLS listen address")
        bindings.add((address, port))
    if any(address != loopback for address, _ in bindings):
        return ()
    return tuple(port for _, port in bindings)


def configured_ports(value):
    ports = value if isinstance(value, list) else str(value).split(",")
    if not ports or any(not re.fullmatch(r"[0-9]{1,5}", str(port).strip()) for port in ports):
        raise ValueError("invalid TLS listener ports")
    numbers = tuple(int(port) for port in ports)
    if any(not 1 <= port <= 65535 for port in numbers) or len(set(numbers)) != len(numbers):
        raise ValueError("invalid TLS listener ports")
    return numbers


def host_parts(name):
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", name):
        return name, name.lower()
    literal = name[1:-1] if name.startswith("[") and name.endswith("]") else name
    if not re.fullmatch(r"[A-Fa-f0-9:.]+", literal):
        raise ValueError("invalid virtual-host name")
    return f"[{literal}]", str(ipaddress.IPv6Address(literal))


def canonical_hostname(host):
    host = host.strip()
    if ":" not in host:
        host = host.rstrip(".")
    _, normalized = host_parts(host)
    return normalized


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


def structured_binding(server, names, loopback):
    flag = server.get("enable_ssl", False)
    if type(flag) is not bool:
        raise ValueError("invalid TLS flag")
    if "listen_address" in server:
        ports = loopback_listener_ports(server["listen_address"], loopback)
    else:
        port_values = server.get("port", [443 if flag else 80])
        if not isinstance(port_values, list) or any(type(port) is not int for port in port_values):
            raise ValueError("HTTP server port must be an array of integers")
        ports = configured_ports(port_values)
    if not flag:
        return False, (), ()
    refs = server.get("ssl_name")
    if not isinstance(refs, list) or not refs or not all(ref in names for ref in refs):
        raise ValueError("incomplete TLS reference")
    hosts = tuple(dict.fromkeys(
        canonical_hostname(host) for vhost in validated_vhosts(server) for host in vhost["host_name"]
    ))
    return True, ports, hosts


def bindings(path, text, loopback):
    if is_structured_config(path, text):
        root = load_structured_config(path, text)
        certificates = root.get("ssl", {}).get("ssl_configs", [])
        if not isinstance(certificates, list):
            raise ValueError("invalid TLS certificate list")
        certificate_names = [row["name"] for row in certificates]
        if len(set(certificate_names)) != len(certificate_names):
            raise ValueError("duplicate TLS certificate name")
        names = {
            row["name"] for row in certificates
            if ((row.get("webtob_certificate_file") and row.get("webtob_certificate_key_file")) or
                (row.get("certificate_file") and row.get("certificate_key_file")))
        }
        for server in http_server_scopes(root["server"]["http"]):
            if server is None:
                yield None
                continue
            try:
                binding = structured_binding(server, names, loopback)
            except (AttributeError, KeyError, TypeError, ValueError):
                binding = None
            yield binding
        return

    flags = {"SSLFLAG", "SSLNAME", "PORT", "LISTEN", "HOSTNAME", "HOSTALIAS"}
    entries = node_properties(text, flags) + node_properties(text, flags, "*VHOST", False)
    certs = node_properties(text, {"CERTIFICATEFILE", "CERTIFICATEKEYFILE"}, "*SSL", False, True)
    if len({entry["_name"] for entry in certs}) != len(certs):
        raise ValueError("duplicate TLS certificate name")
    names = {entry["_name"] for entry in certs if entry.get("CERTIFICATEFILE") and entry.get("CERTIFICATEKEYFILE")}
    for entry in entries:
        flag = entry.get("SSLFLAG", "N").upper()
        ports = (loopback_listener_ports(entry["LISTEN"].split(","), loopback) if "LISTEN" in entry
                 else configured_ports(entry.get("PORT", "443" if flag == "Y" else "80")))
        if flag == "Y":
            if entry.get("SSLNAME") not in names:
                raise ValueError("invalid TLS certificate reference")
            hosts = tuple(dict.fromkeys(
                canonical_hostname(host)
                for host in re.split(r"[,\s]+", f'{entry.get("HOSTNAME", "")} {entry.get("HOSTALIAS", "")}')
                if host
            ))
            yield True, ports, hosts
        elif flag == "N":
            yield False, (), ()
        else:
            raise ValueError("unknown SSLFlag value")


def handshake(context, host, port, address):
    host = canonical_hostname(host)
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("invalid TLS port")
    with socket.create_connection((address, port), timeout=4) as connection:
        with context.wrap_socket(connection, server_hostname=host):
            pass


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


def inspect(paths, endpoints, ca_file, loopback):
    enabled = disabled = unknown = verified = 0
    expected_ports = Counter()
    expected_hosts = Counter()
    unresolved_ports = False
    for path in paths:
        try:
            states = list(bindings(path, read_config(path), ipaddress.ip_address(loopback)))
            for state in states:
                if state is None:
                    unknown += 1
                    continue
                tls_enabled, ports, hosts = state
                if tls_enabled:
                    enabled += (len(ports) or 1) * (len(hosts) or 1)
                    unresolved_ports |= not ports
                    if hosts:
                        expected_hosts.update((host, port) for host in hosts for port in ports)
                    else:
                        expected_ports.update(ports)
                else:
                    disabled += 1
        except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
            unknown += 1

    if endpoints:
        try:
            endpoint_keys = {(canonical_hostname(host), int(port)) for host, port in endpoints}
            remaining = Counter(endpoint_keys)
            remaining.subtract(expected_hosts)
            if (not ipaddress.ip_address(loopback).is_loopback or len(endpoints) != len(endpoint_keys)
                    or unresolved_ports or any(count < 0 for count in remaining.values())
                    or Counter(port for _, port in remaining.elements()) != expected_ports):
                raise ValueError("loopback proof requires unique endpoints matching configured TLS hosts and ports")
            context = ssl.create_default_context(cafile=ca_file)
            for host, port in endpoints:
                handshake(context, host, port, loopback)
                verified += 1
        except (OSError, ValueError):
            unknown += 1

    if disabled and not enabled and not unknown and not verified:
        verdict = "VULNERABLE"
    elif enabled and enabled == verified and not unknown:
        verdict = "GOOD"
    else:
        verdict = "MANUAL"
    print(verdict, enabled, disabled, verified, unknown)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", nargs=2, metavar=("HOST", "PORT"), action="append", default=[])
    parser.add_argument("--ca-file")
    parser.add_argument("--loopback", default="127.0.0.1")
    parser.add_argument("configs", nargs="*")
    args = parser.parse_intermixed_args()
    inspect(args.configs, args.endpoint, args.ca_file, args.loopback)
PYTHON
}

ITEM_ID="WEB-20"
ITEM_NAME="SSL/TLS 활성화"
GUIDELINE_PURPOSE="서버와 클라이언트 간 통신 시 데이터의 평문 전송을 사용하지 않고 데이터가 암호화되는 SSL/TLS 인증 암호화 접속을 통해 스니핑을 통한 정보 유출의 위험을 방지하기 위함"
GUIDELINE_THREAT="웹상의 데이터 통신 시 서버와 클라이언트 간에 데이터를 평문 전송하는 경우, 간단한 도청(스니핑)을 통해 정보가 탈취 및 도용될 위험이 존재함 SSL/TLS가 활성화되어 있지 않을 경우, 데이터는 암호화되지 않아 공격자가 중간에서 데이터를 가로채거나 도청할 수 있으며, 더 나아가 평문으로 전송되어 중간에서 변경될 우려가 있어 데이터의 정확성이 훼손될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SSL/TLS 설정이 활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="SSL/TLS 설정이 비활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 SSL/TLS 활성화 설정"

# 적용 중인 전체 설정을 전달합니다. TLS 포트마다 --endpoint 뒤에 호스트명 또는 IP 주소와 포트를 지정합니다.
# 주소별 Listen 설정은 모두 지정한 루프백 주소와 일치해야 자동 검증합니다.
# 연결은 대상 호스트 또는 컨테이너의 루프백에서만 수행합니다.
# 기관 인증서가 필요하면 --ca-file 경로를 지정합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 TLS 리스너와 인증서 설정, 루프백 연결 증적을 확인하세요."
evidence=""
if scan="$(inspect_evidence "$@" 2>/dev/null)"; then
    read -r result enabled disabled verified unknown <<< "$scan"
    evidence="TLS 설정 ${enabled}개, TLS 미설정 ${disabled}개, 인증서 검증 연결 ${verified}개, 확인 필요 ${unknown}개"
    case "$result" in
        GOOD) status="양호"; summary="설정된 TLS 서비스의 인증서와 연결을 확인했습니다." ;;
        VULNERABLE) status="취약"; summary="제공된 운영 설정에 활성화된 TLS 리스너가 없습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "local WebtoB configuration and TLS handshake review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
