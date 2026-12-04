#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 웹 서비스 경로 내 불필요한 파일 제거
# @Description : 배포 애플리케이션 경로의 기본 매뉴얼과 예제 점검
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

default_content_exists() (
    local path="$1" relative="$2" component
    local -a components entries
    IFS=/ read -r -a components <<< "$relative"
    for component in "${components[@]}"; do
        [[ -x "$path" ]] || return 2
        path="$path/$component"
        [[ ! -L "$path" ]] || return 2
        [[ -e "$path" ]] || return 1
        if [[ "$relative" == *.war && "$path" == */"$relative" && -f "$path" ]]; then
            [[ -r "$path" ]] && return 0
            return 2
        fi
        [[ -d "$path" ]] || return 2
    done
    [[ -r "$path" && -x "$path" ]] || return 2
    shopt -s dotglob nullglob
    entries=("$path"/*)
    if (( ${#entries[@]} )); then
        return 0
    fi
    return 2
)



inspect_tomcat_app_bases() {
    python3 - "$@" <<'PYTHON'
from pathlib import Path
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


def usable_path(value):
    return bool(value and "${" not in value and value.isprintable())


def context_evidence(context, deployment, reference):
    if context.tag != "Context":
        return "UNRESOLVED"
    value = context.get("docBase")
    if value is None:
        return None
    if not usable_path(value):
        return "UNRESOLVED"
    deployed = deployment / value
    try:
        location = deployed.resolve(strict=True)
        for name in ("docs", "examples", "ROOT"):
            original = reference / name
            if original.exists() and location.samefile(original):
                return "DEFAULT_CONTEXT"
    except (OSError, RuntimeError):
        return "UNRESOLVED"
    app_base = deployment.resolve()
    if location != app_base and app_base not in location.parents:
        return "UNRESOLVED"
    return None


def app_bases(base, reference):
    root = read_descriptor(base / "conf/server.xml")
    engines = root.findall("./Service/Engine")
    if root.tag != "Server" or not any(engine.findall("Host") for engine in engines):
        raise ValueError("Tomcat host inventory unavailable")
    for engine in engines:
        for host in engine.findall("Host"):
            value = host.get("appBase", "webapps")
            if not usable_path(value):
                yield "UNRESOLVED"
                continue
            deployment = base / value
            yield str(deployment)
            contexts = host.findall("Context")
            names = (engine.get("name"), host.get("name"))
            xml_base = host.get("xmlBase")
            if xml_base is not None and not usable_path(xml_base):
                yield "UNRESOLVED"
            elif xml_base is not None or all(usable_path(name) for name in names):
                directory = base / xml_base if xml_base is not None else base / "conf" / names[0] / names[1]
                try:
                    for descriptor in directory.iterdir():
                        if descriptor.suffix == ".xml":
                            try:
                                contexts.append(read_descriptor(descriptor))
                            except (OSError, ValueError, ET.ParseError):
                                yield "UNRESOLVED"
                except FileNotFoundError:
                    if xml_base is not None:
                        yield "UNRESOLVED"
                except OSError:
                    yield "UNRESOLVED"
            for context in contexts:
                evidence = context_evidence(context, deployment, reference)
                if evidence is not None:
                    yield evidence


if __name__ == "__main__":
    try:
        base = Path(sys.argv[1])
        if not base.is_absolute() or base == Path("/"):
            raise ValueError("invalid CATALINA_BASE")
        for directory in dict.fromkeys(app_bases(base, Path(sys.argv[2]) / "webapps.dist")):
            print(directory)
    except (OSError, ValueError, ET.ParseError):
        sys.exit(1)
PYTHON
}

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"
GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

inspect_app_bases() {
    local catalina_base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    local marker="${CATALINA_HOME:-}/bin/catalina.sh"
    local shipped_root="${CATALINA_HOME:-}/webapps.dist/ROOT/index.jsp"
    local app_bases app_base path deployed_root found=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="Tomcat Host의 배포 경로와 기본 샘플 및 매뉴얼을 확인하세요."

    if [[ -n "${CIIP_TOMCAT_WEBAPPS_DIR:-}" ]]; then
        app_bases="$CIIP_TOMCAT_WEBAPPS_DIR"
        if [[ "$app_bases" == *[[:cntrl:]]* ]]; then app_bases=UNRESOLVED; fi
    else
        app_bases="$(inspect_tomcat_app_bases "$catalina_base" "${CATALINA_HOME:-}" 2>/dev/null)" ||
            app_bases=UNRESOLVED
    fi
    if [[ -n "${CATALINA_HOME:-}" && -f "$marker" && -x "$marker" ]]; then
        while IFS= read -r app_base; do
            if [[ "$app_base" == DEFAULT_CONTEXT ]]; then
                found=$((found + 1))
                continue
            fi
            if [[ "$app_base" != /* ]] ||
                ! app_base="$(cd -- "$app_base" 2>/dev/null && pwd -P)" || [[ "$app_base" == / ]]; then
                incomplete=$((incomplete + 1))
                continue
            fi
            for path in docs examples docs.war examples.war; do
                if default_content_exists "$app_base" "$path"; then
                    found=$((found + 1))
                elif [[ $? == 2 ]]; then
                    incomplete=$((incomplete + 1))
                fi
            done
            deployed_root="$app_base/ROOT/index.jsp"
            if [[ -f "$shipped_root" && -f "$deployed_root" && ! -L "$shipped_root" && ! -L "$deployed_root" ]] &&
                cmp -s -- "$shipped_root" "$deployed_root"; then
                found=$((found + 1))
            fi
        done <<< "$app_bases"
        evidence="기본 콘텐츠 ${found}건, 추가 확인 ${incomplete}건"
        if (( found )); then
            result="VULNERABLE" status="취약"
            summary="Tomcat 배포 경로에 기본 샘플 또는 매뉴얼이 남아 있습니다."
        elif (( ! incomplete )); then
            result="GOOD" status="양호"
            summary="점검한 Tomcat 배포 경로에서 기본 샘플 또는 매뉴얼을 찾지 못했습니다."
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "Tomcat Host appBase and vendor default-content paths" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

inspect_app_bases
