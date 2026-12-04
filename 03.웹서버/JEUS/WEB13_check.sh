#!/bin/bash
# KISA CIIP 2026 | JEUS | WEB-13 | DB 연결 설정 파일 노출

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


def matching_children(parent, prefix, *names):
    for child in parent:
        name = child.tag.rsplit("}", 1)[-1]
        if name in names:
            if child.tag != prefix + name:
                raise ValueError("unexpected element namespace")
            yield child


def identifier(element, prefix, key):
    fields = list(matching_children(element, prefix, key))
    if len(fields) > 1 or (fields and len(fields[0])):
        raise ValueError("invalid data source identifier field")
    return (fields[0].text or "").strip() if fields else ""


def application_bindings(root, prefix, domain_names):
    jdbc_prefixes = ("jdbc/", "/jdbc/", "java:comp/env/jdbc/")
    records = set()
    incomplete = False
    for reference in root:
        name = reference.tag.rsplit("}", 1)[-1]
        if name not in ("res-ref", "res-env-ref"):
            continue
        try:
            if reference.tag != prefix + name:
                raise ValueError("unexpected resource reference namespace")
            bindings = list(matching_children(reference, prefix, "jndi-info"))
            if not bindings:
                raise ValueError("resource binding missing")
        except ValueError:
            incomplete = True
            continue
        for binding in bindings:
            try:
                logical = identifier(binding, prefix, "ref-name")
                export = identifier(binding, prefix, "export-name")
                if not (logical or export):
                    raise ValueError("resource binding has no identifier")
                if logical.startswith(jdbc_prefixes) or export.startswith(jdbc_prefixes) or export in domain_names:
                    if not export:
                        raise ValueError("data source export name missing")
                    records.add(export)
            except ValueError:
                incomplete = True
    return records, incomplete


def jndi_name(element, prefix, keys):
    names = [identifier(element, prefix, key) for key in keys]
    for name in names:
        if name:
            return name
    raise ValueError("data source identifier missing")


def inspect_descriptor(root, root_name, domain_names):
    prefix = root.tag[:-len(root_name)]
    records = []
    identifiers = ("export-name", "jndi-name", "data-source-id")
    scope = matching_children(root, prefix, "resources") if root_name == "domain" else [root]
    for parent in scope:
        for source in matching_children(parent, prefix, "data-source", "datasource", "cluster-data-source"):
            definitions = list(matching_children(source, prefix, "database", "cluster-ds"))
            if definitions:
                if len(definitions) != len(source):
                    raise ValueError("mixed data source layouts")
                records.extend(jndi_name(entry, prefix, identifiers) for entry in definitions)
            elif len(source) or (source.text or "").strip() or source.tag != prefix + "data-source":
                records.append(jndi_name(source, prefix, identifiers))
    distinct = set(records)
    if root_name == "domain" and len(distinct) != len(records):
        raise ValueError("duplicate data source definitions")
    if root_name == "jeus-web-dd":
        bindings, incomplete = application_bindings(root, prefix, domain_names)
        return distinct | bindings, incomplete
    return distinct, False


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


def inspect(policy, domain, applications):
    checked = exposed = excess = incomplete = 0
    domain_names = set()
    try:
        approved = set(read_config(policy).splitlines())
        if any(not value or value != value.strip() for value in approved):
            raise ValueError("invalid approved resource name")
    except (OSError, ValueError):
        approved = None
        incomplete += 1

    for path, root_name in [(domain, "domain"), *((app, "jeus-web-dd") for app in applications)]:
        try:
            root, mode = read_descriptor_with_mode(path)
            if root.tag not in {root_name, "{http://www.tmaxsoft.com/xml/ns/jeus}" + root_name}:
                raise ValueError("unexpected JEUS descriptor")
            unsafe = bool(mode & 0o7177)
            exposed += unsafe and root_name == "domain"
            records, partial = inspect_descriptor(root, root_name, domain_names)
            if root_name == "domain":
                domain_names = records
            checked += not partial
            incomplete += partial
            exposed += unsafe and root_name != "domain" and bool(records)
            if approved is not None:
                excess += len(records - approved)
        except (OSError, ValueError, ET.ParseError):
            incomplete += 1

    verdict = "VULNERABLE" if exposed or excess else "MANUAL" if incomplete or not checked else "GOOD"
    print(verdict, checked, exposed, excess, incomplete)


if __name__ == "__main__":
    policy, domain, *applications = sys.argv[1:]
    inspect(policy, domain, applications)
PYTHON
}

ITEM_ID="WEB-13"
ITEM_NAME="웹 서비스 설정 파일 노출 제한"
GUIDELINE_PURPOSE="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우"
GUIDELINE_REMEDIATION="DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정"

# domain.xml 뒤에 적용 중인 모든 jeus-web-dd.xml을 전달합니다.
# CIIP_JEUS_APPROVED_DATA_SOURCES에 승인된 JNDI 이름(없으면 데이터 소스 ID) 목록을 지정합니다.
# 불필요한 스크립트 매핑 및 웹 경로 노출을 별도로 확인한 결과를
# CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW에 RESTRICTED 또는 EXPOSED로 지정합니다.
result="MANUAL"
status="수동진단"
summary="운영 설정과 승인 데이터 소스 및 웹 경로 접근 제한을 확인하세요."
evidence=""
if [[ $# -gt 0 ]] && scan="$(inspect_evidence "${CIIP_JEUS_APPROVED_DATA_SOURCES:-}" "$@" 2>/dev/null)"; then
    read -r result checked exposed excess incomplete <<< "$scan"
    evidence="서술자 ${checked}개, 설정 권한 초과 ${exposed}개, 미승인 연결 ${excess}개, 확인 필요 ${incomplete}개"
    if [[ "$result" == VULNERABLE || "${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW:-}" == EXPOSED ]]; then
        result="VULNERABLE"
        status="취약"
        summary="설정 권한 초과, 미승인 DB 연결 또는 웹 경로 노출이 확인됐습니다."
    elif [[ "$result" == GOOD && "${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW:-}" == RESTRICTED ]]; then
        status="양호"
        summary="설정 권한과 DB 연결이 기준에 맞고 웹 접근 제한을 확인했습니다."
    else
        result="MANUAL"
    fi
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only JEUS data source configuration review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
