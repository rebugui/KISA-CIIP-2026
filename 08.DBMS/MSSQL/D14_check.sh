#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1


ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

inspect_path_chain() {
    local candidate="$1" seen mode display octal owner
    while :; do
        for seen in ${checked_paths[@]+"${checked_paths[@]}"}; do
            [[ "$candidate" != "$seen" ]] || return 0
        done
        checked_paths+=("$candidate")
        ciip_display_name display "$candidate"
        if ! mode="$(command_exec stat -Lc '%a' -- "$candidate" 2>/dev/null)" ||
           [[ ! "$mode" =~ ^[0-7]{1,4}$ ]]; then
            details+=$'\n'"- 경로 $display: 권한 확인 불가"
            unavailable=$((unavailable + 1))
        else
            printf -v octal '%04o' "$((8#$mode))"
            details+=$'\n'"- 경로 $display: $octal"
            owner=""
            if ciip_reference_begin; then
                owner=$(command_exec stat -Lc '%u' -- "$candidate" 2>/dev/null) || owner=""
                ciip_reference_end
            fi
            if [[ "$owner" =~ ^[0-9]+$ ]]; then details+=", 소유자 UID $owner"
            else details+=", 소유자 확인 불가"; fi
            checked=$((checked + 1))
            if { [[ -d "$candidate" ]] && (( (8#$mode & 01003) == 0003 )); } ||
               { [[ ! -d "$candidate" ]] && (( 8#$mode & 0002 )); }; then
                writable=$((writable + 1))
            fi
        fi
        [[ "$candidate" != / ]] || return 0
        candidate="${candidate%/*}"
        candidate="${candidate:-/}"
    done
}

# A local port can lead into a container, so the server must use this host's file system.
local_server_running() {
    local list pid
    list=$(command_exec LC_ALL=C ps -e -o pid= -o comm= 2>/dev/null) || return 1
    for pid in $(LC_ALL=C awk '{ sub(/.*\//, "", $2) } $2 == "sqlservr" { print $1 }' <<< "$list"); do
        [[ ! "/proc/$pid/root/." -ef /. ]] || return 0
        if [[ -d "/proc/$pid" && ! -e "/proc/$pid/root/." ]]; then server_hidden=1; fi
    done
    return 1
}

# Linux 설치가 정한 위치에서 실제로 있는 것만 고른다.
find_default_paths() {
    local base=/var/opt/mssql path
    [[ -d "$base" ]] || return 0
    defaults=("$base")
    for path in "$base/mssql.conf" "$base/data" "$base/data/master.mdf" "$base/log" "$base/secrets" "$base/secrets/machine-key"; do
        [[ ! -e "$path" ]] || defaults+=("$path")
    done
    if [[ ! -x "$base" ]]; then details+=$'\n'"- 경로 $base 아래 파일: 확인 불가 (접근 권한 없음)"; unavailable=$((unavailable + 1))
    elif [[ ! -e "$base/mssql.conf" ]]; then details+=$'\n'"- 설정 파일 $base/mssql.conf: 없음"; fi
}

diagnose() {
    local path resolved checked=0 writable=0 unavailable=0 evidence="" details="" display server_hidden=0
    local -a checked_paths=() defaults=()
    local scope="지정 경로"
    local result="MANUAL" status="수동진단"
    local summary="대상 SQL Server의 주요 파일과 디렉터리를 확인하세요. Linux 대상 호스트에서 확인한 경로를 인수로 전달하거나 Windows 대상 호스트의 파일과 레지스트리 ACL을 검토하세요."

    if [[ $# == 0 && -n "${CIIP_MSSQL_CONFIG:-}" ]]; then
        set -- "$CIIP_MSSQL_CONFIG"
    fi
    if (( ! $# )) && local_server_running; then
        find_default_paths
        if (( ${#defaults[@]} )); then
            scope="기본 설치 경로"
            set -- "${defaults[@]}"
        fi
    fi
    for path in "$@"; do
        if [[ "$path" != /* || "$path" =~ [[:cntrl:]] || ! ( -f "$path" || -d "$path" ) ]] ||
           ! resolved="$(command_exec realpath -e -- "$path" 2>/dev/null)" || [[ "$resolved" =~ [[:cntrl:]] ]]; then
            ciip_display_name display "$path"
            details+=$'\n'"- 경로 $display: 실제 경로 확인 불가"
            unavailable=$((unavailable + 1))
            continue
        fi
        path=${path%/}
        path=${path:-/}
        inspect_path_chain "$path"
        if [[ "$resolved" != "$path" ]]; then
            inspect_path_chain "$resolved"
        fi
    done

    if (( $# )); then
        evidence="- $scope 및 상위 디렉터리 권한 조회 성공: ${checked}건"$'\n'"- 조회한 경로 중 기타 사용자 쓰기 권한 위반: ${writable}건"$'\n'"- 조회 불가: ${unavailable}건"
        evidence+="$details"
        command_none "조회 가능한 절대경로 없음"
        summary="주요 파일 목록의 완전성, 파일 소유자와 그룹 구성원, 상위 디렉터리 권한 및 ACL을 확인하세요."
        if (( writable )); then
            result="VULNERABLE" status="취약"
            summary="주요 파일, 디렉터리 또는 상위 디렉터리에 기타 사용자 쓰기 비트가 설정되어 있습니다."
        fi
    else
        evidence="- 주요 파일 및 디렉터리 경로: 미지정"
        if (( server_hidden )); then
            evidence+=$'\n- 기본 설치 경로: 확인 불가 (실행 중인 sqlservr의 루트 경로를 읽을 권한 없음, sqlservr 실행 계정(mssql)으로 실행 필요)'
        else
            evidence+=$'\n- 기본 설치 경로: 확인하지 않음 (이 서버에서 실행 중인 sqlservr 또는 /var/opt/mssql 폴더를 확인하지 못함)'
        fi
        command_none "경로 미지정"
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

source "$SCRIPT_DIR/lib/local_host.sh" || exit 1
catalog_require_server_host "${DB_HOST:-localhost}" "주요 파일 및 상위 디렉터리의 소유자·권한과 ACL"

diagnose "$@"
