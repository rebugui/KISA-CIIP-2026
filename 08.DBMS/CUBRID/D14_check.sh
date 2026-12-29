#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | CUBRID | D-14 | 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1


ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

read_mode() {
    local mode
    if ! mode="$(command_exec stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(command_exec stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_owner() {
    local owner
    owner="$(command_exec stat -c '%u' "$1" 2>/dev/null || command_exec stat -f '%u' "$1" 2>/dev/null)" || return 1
    [[ "$owner" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$owner"
}

has_uncertain_acl() {
    local listing permissions
    local flags=-ld
    if [[ "$(command_exec uname -s)" == Darwin ]]; then flags=-lde; fi
    listing="$(command_exec LC_ALL=C ls "$flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

# cub_master runs once per installation; a second one is a target this run did not check.
other_installations() {
    local home=$1 list count pid
    if [[ "$OSTYPE" == linux* ]] && (( EUID != 0 )) && [[ -e /proc/self/status && ! -r /proc/1/status ]]; then
        printf '다른 계정의 프로세스를 볼 수 없어 다른 CUBRID 설치의 실행 여부를 확인하지 못했습니다.'
        return 0
    fi
    list=$(command_exec LC_ALL=C UNIX95=1 ps -e -o pid= -o comm= 2>/dev/null) || return 1
    list=$(command_exec LC_ALL=C awk '{ sub(/.*\//, "", $2) } $2 == "cub_master" { print $1 }' <<< "$list") || return 1
    count=$(command_exec LC_ALL=C awk 'NF { found++ } END { print found+0 }' <<< "$list") || return 1
    if (( count > 1 )); then
        printf '점검하지 않은 다른 CUBRID 설치가 실행 중입니다(cub_master %s개).' "$count"
    elif (( count == 1 )) && [[ -e /proc/self/exe && ! "/proc/$list/exe" -ef "$home/bin/cub_master" ]]; then
        printf '실행 중인 cub_master가 점검한 설치의 것인지 확인하지 못했습니다.'
    fi
}

diagnose() {
    local home="${CUBRID:-}" config_dir config file_mode dir_mode home_mode
    local server server_owner="" server_mode bin_owner bin_mode owner path owners_unverified=0 acls_unverified=0
    local component component_mode writable_component=0 unverified_component=0
    local -a paths
    local physical_home parent_mode parents_unverified=0 writable_parents=0
    local result="MANUAL" status="수동진단" evidence="- 설치 경로 및 cubrid.conf 권한: 확인 불가"
    command_none "설치 경로 또는 설정 파일 확인 불가"
    local summary="CUBRID 설치 경로와 conf/cubrid.conf의 권한을 확인하세요."

    home="${home%/}"
    config_dir="$home/conf"
    config="$config_dir/cubrid.conf"
    server="$home/bin/cub_server"
    if [[ "$home" == /* && "$home" != / && ! -L "$home" && -d "$config_dir" && ! -L "$config_dir" &&
          -f "$config" && ! -L "$config" ]] &&
        file_mode="$(read_mode "$config")" && dir_mode="$(read_mode "$config_dir")" &&
        home_mode="$(read_mode "$home")"; then
        evidence="- 점검한 설치 경로: ${home}"$'\n'"- 설치 디렉터리: ${home_mode}"$'\n'"- conf: ${dir_mode}"$'\n'"- cubrid.conf: ${file_mode}"
        if [[ ! -L "$home/bin" && -f "$server" && ! -L "$server" ]] &&
            bin_mode="$(read_mode "$home/bin")" && server_mode="$(read_mode "$server")" &&
            (( ((8#$bin_mode | 8#$server_mode) & 0022) == 0 )) &&
            ! has_uncertain_acl "$home/bin" && ! has_uncertain_acl "$server" &&
            bin_owner="$(read_owner "$home/bin")" && owner="$(read_owner "$server")" &&
            [[ "$bin_owner" == 0 || "$bin_owner" == "$owner" ]]; then
            server_owner="$owner"
        fi
        paths=("$home" "$config_dir" "$config")
        for component in cubrid_broker.conf cm.conf cm.pass cmdb.pass; do
            path="$config_dir/$component"
            [[ -e "$path" || -L "$path" ]] || continue
            if [[ -L "$path" || ! -f "$path" ]] || ! component_mode="$(read_mode "$path")"; then
                evidence+=$'\n'"- ${component}: 경로 유형 또는 권한 확인 필요"
                unverified_component=1
                continue
            fi
            paths+=("$path")
            evidence+=$'\n'"- ${component}: ${component_mode}"
            if (( (8#$component_mode & 0002) != 0 )); then
                writable_component=1
            elif (( (8#$component_mode & 0020) != 0 )); then
                unverified_component=1
            fi
        done
        for path in "${paths[@]}"; do
            if ! owner="$(read_owner "$path")" || [[ "$owner" != 0 && "$owner" != "$server_owner" ]]; then
                owners_unverified=$((owners_unverified + 1))
            fi
            if has_uncertain_acl "$path"; then
                acls_unverified=$((acls_unverified + 1))
            fi
        done
        if physical_home="$(
            if cd -P -- "$home" 2>/dev/null; then
                ciip_exec_with_display "cd -P -- $(command_quote "$home") && " "" pwd -P
            else
                rc=$?
                command_raw "cd -P -- $(command_quote "$home")" /dev/null "$rc"
                exit "$rc"
            fi
        )" && [[ "$physical_home" == "$home" ]]; then
            local display
            path="$home"
            while [[ "$path" != / ]]; do
                path="${path%/*}"
                path="${path:-/}"
                ciip_display_name display "$path"
                if parent_mode="$(read_mode "$path")"; then
                    evidence+=$'\n'"- 상위 경로 $display: $parent_mode"
                    # A trusted sticky directory protects entries owned by trusted users.
                    if (( (8#$parent_mode & 01000) == 0 )); then
                        if (( (8#$parent_mode & 0003) == 0003 )); then
                            writable_parents=$((writable_parents + 1))
                        elif (( (8#$parent_mode & 0022) != 0 )); then
                            parents_unverified=$((parents_unverified + 1))
                        fi
                    fi
                else
                    evidence+=$'\n'"- 상위 경로 $display: 권한 확인 불가"
                    parents_unverified=$((parents_unverified + 1))
                fi
                if ! owner="$(read_owner "$path")" || [[ "$owner" != 0 && "$owner" != "$server_owner" ]]; then
                    owners_unverified=$((owners_unverified + 1))
                fi
                if has_uncertain_acl "$path"; then
                    acls_unverified=$((acls_unverified + 1))
                fi
            done
        else
            parents_unverified=$((parents_unverified + 1))
        fi
        evidence+=$'\n'"- 설치 실행 파일 UID: ${server_owner:-확인 불가}"$'\n'"- 소유자 추가 확인: ${owners_unverified}건"
        evidence+=$'\n'"- ACL 추가 확인: ${acls_unverified}건"$'\n'"- 기타 사용자 변경 가능 상위 경로: ${writable_parents}건"
        evidence+=$'\n'"- 상위 경로 추가 확인: ${parents_unverified}건"
        if (( writable_component || (8#$file_mode & 0002) != 0 ||
              (8#$dir_mode & 0003) == 0003 || (8#$home_mode & 0003) == 0003 )); then
            result="VULNERABLE"
            status="취약"
            summary="CUBRID 설정·비밀번호 파일 또는 설치·설정 디렉터리에 모든 사용자 쓰기 권한이 있습니다."
        elif (( writable_parents )); then
            result="VULNERABLE"
            status="취약"
            summary="설치 상위 디렉터리에서 기타 사용자가 하위 경로 항목을 변경할 수 있습니다."
        elif [[ -n "$server_owner" ]] &&
             (( ! unverified_component && ! owners_unverified && ! acls_unverified && ! parents_unverified &&
                ((8#$dir_mode | 8#$home_mode) & 0022) == 0 &&
                (8#$file_mode == 0600 || 8#$file_mode == 0640) )); then
            result="GOOD"
            status="양호"
            summary="cubrid.conf가 600 또는 640이며 확인한 구성·비밀번호 파일과 설치·설정 디렉터리에 그룹·기타 사용자 쓰기 권한이 없습니다."
        else
            summary="설정 파일 및 설치 경로와 그 상위 디렉터리의 소유자, ACL 및 수정 권한을 확인하세요."
        fi
    fi

    local gap
    if [[ "$result" == GOOD && -z "${CIIP_CUBRID_EVIDENCE_TARGET:-}" ]]; then
        gap=$(other_installations "$home") || gap='다른 CUBRID 설치의 실행 여부를 확인하지 못했습니다.'
        if [[ -n "$gap" ]]; then
            result="MANUAL"
            status="수동진단"
            summary="$gap 점검한 설치 경로: $home"
        fi
    fi

    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}" pid
    if [[ -n "$target" ]]; then
        if pid="$(cubrid_installation_pid "$home" "$target")"; then
            evidence+=$'\n'"- 대상 DB $target: 서버 PID $pid, 설치 디렉터리와 실행 이미지 일치"
        else
            result="MANUAL"
            status="수동진단"
            summary="대상 DB의 로컬 서버 PID, 설치 디렉터리와 실행 이미지를 대조할 수 없습니다. 서비스 계정이나 프로세스 조회 권한으로 대상 호스트에서 확인하세요."
            evidence+=$'\n- 대상 DB와 설치 경로의 귀속: 확인 불가'
        fi
    fi
    cubrid_process_facts
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

dbms_check() {
    diagnose
}
dbms_run "$@"
