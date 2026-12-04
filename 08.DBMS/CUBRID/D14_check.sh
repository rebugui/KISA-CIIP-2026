#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-14 | 주요 설정 파일 권한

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
    if ! mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_owner() {
    local owner
    owner="$(stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null)" || return 1
    [[ "$owner" =~ ^[0-9]+$ ]] || return 1
    printf '%s' "$owner"
}

has_uncertain_acl() {
    local listing permissions
    local flags=-ld
    if [[ "$(uname -s)" == Darwin ]]; then flags=-lde; fi
    listing="$(LC_ALL=C ls "$flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

# Under QEMU user emulation /proc/PID/exe identifies the interpreter. Match
# the guest image's first file mapping to its path, device and inode instead.
cubrid_mapped_binary() {
    local directory=$1 binary=$2 interpreter=$3 device inode identity
    case "$interpreter" in
        /usr/bin/qemu-*|/run/rosetta/rosetta) ;;
        *) return 1 ;;
    esac
    # Docker may register the host interpreter without installing it in the guest.
    local interpreter_owner interpreter_mode
    read -r interpreter_owner interpreter_mode < <(stat -Lc '%u %a' "$directory/exe" 2>/dev/null) || return 1
    [[ "$interpreter_owner" == 0 && "$interpreter_mode" =~ ^[0-7]{3,4}$ ]] &&
        (( (8#$interpreter_mode & 0022) == 0 )) || return 1
    read -r device inode < <(stat -Lc '%d %i' -- "$binary" 2>/dev/null) || return 1
    [[ "$device" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ ]] || return 1
    # Linux dev_t encoding, formatted like the device field in /proc/PID/maps.
    printf -v identity '%02x:%02x' "$(( ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000) ))" \
        "$(( (device & 0xff) | ((device >> 12) & 0xffffff00) ))"
    LC_ALL=C awk -v device="$identity" -v inode="$inode" -v binary="$binary" '
        $2 ~ /^r/ && $3 ~ /^0+$/ && $4 == device && ("i" $5) == ("i" inode) {
            for (i=1; i<=5; i++) sub(/^[^[:space:]]+[[:space:]]+/, "")
            if ($0 == binary) found=1
        }
        END { exit !found }
    ' "$directory/maps" 2>/dev/null
}

cubrid_installation_pid() {
    local home=$1 target=$2 database=${2%%@*} host=${2#*@} binary directory name argument
    local before after process_home interpreter found='' image previous last index
    [[ -n "$DBMS_TARGET" && "$target" == "$DBMS_TARGET" && "$home" == /* && "$home" != / ]] || return 1
    if [[ "$target" == *@* && "$host" != localhost && "$host" != 127.0.0.1 && "$host" != "$(uname -n)" ]]; then return 1; fi
    binary="$(realpath "$home/bin/cub_server" 2>/dev/null)" && [[ -f "$binary" ]] || return 1
    for directory in /proc/[0-9]*; do
        { IFS= read -r name < "$directory/comm"; } 2>/dev/null || continue
        [[ "$name" == cub_server ]] || continue
        before=$(awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" =~ ^[0-9]+$ ]] || continue
        previous='' last='' image='' index=0
        while IFS= read -r -d '' argument; do
            if (( index == 1 )); then image=$argument; fi
            previous=$last; last=$argument; index=$((index + 1))
        done < "$directory/cmdline" 2>/dev/null || return 1
        [[ "${previous##*/}" == cub_server && "$last" == "$database" ]] || continue
        [[ -z "$found" ]] || return 1
        process_home=''
        while IFS= read -r -d '' argument; do
            if [[ "$argument" == CUBRID=* ]]; then
                [[ -z "$process_home" ]] || return 1
                process_home=${argument#CUBRID=}
            fi
        done < "$directory/environ" 2>/dev/null || return 1
        [[ "$process_home" == /* && "$directory/root$process_home" -ef "$home" ]] || return 1
        if [[ ! "$directory/exe" -ef "$binary" ]]; then
            interpreter=$(readlink "$directory/exe" 2>/dev/null) || return 1
            [[ "$image" == /* && "$directory/root$image" -ef "$binary" ]] || return 1
            cubrid_mapped_binary "$directory" "$binary" "$interpreter" || return 1
        fi
        after=$(awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" == "$after" ]] || return 1
        found=${directory##*/}
    done
    [[ -n "$found" ]] && printf '%s\n' "$found"
}

diagnose() {
    local home="${CUBRID:-}" config_dir config file_mode dir_mode home_mode
    local server server_owner="" server_mode bin_owner bin_mode owner path owners_unverified=0 acls_unverified=0
    local component component_mode writable_component=0 unverified_component=0
    local -a paths
    local physical_home parent_mode parents_unverified=0 writable_parents=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="CUBRID 설치 경로와 conf/cubrid.conf의 권한을 확인하세요."

    home="${home%/}"
    config_dir="$home/conf"
    config="$config_dir/cubrid.conf"
    server="$home/bin/cub_server"
    if [[ "$home" == /* && "$home" != / && ! -L "$home" && -d "$config_dir" && ! -L "$config_dir" &&
          -f "$config" && ! -L "$config" ]] &&
        file_mode="$(read_mode "$config")" && dir_mode="$(read_mode "$config_dir")" &&
        home_mode="$(read_mode "$home")"; then
        evidence="설치 디렉터리: ${home_mode}"$'\n'"conf: ${dir_mode}"$'\n'"cubrid.conf: ${file_mode}"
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
                evidence+=$'\n'"${component}: 경로 유형 또는 권한 확인 필요"
                unverified_component=1
                continue
            fi
            paths+=("$path")
            evidence+=$'\n'"${component}: ${component_mode}"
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
        if physical_home="$(cd -P -- "$home" 2>/dev/null && pwd -P)" && [[ "$physical_home" == "$home" ]]; then
            path="$home"
            while [[ "$path" != / ]]; do
                path="${path%/*}"
                path="${path:-/}"
                if parent_mode="$(read_mode "$path")"; then
                    # A trusted sticky directory protects entries owned by trusted users.
                    if (( (8#$parent_mode & 01000) == 0 )); then
                        if (( (8#$parent_mode & 0003) == 0003 )); then
                            writable_parents=$((writable_parents + 1))
                        elif (( (8#$parent_mode & 0022) != 0 )); then
                            parents_unverified=$((parents_unverified + 1))
                        fi
                    fi
                else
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
        evidence+=$'\n'"설치 실행 파일 UID: ${server_owner:-확인 불가}, 소유자 추가 확인: ${owners_unverified}건, ACL 추가 확인: ${acls_unverified}건"
        evidence+=$'\n'"기타 사용자 변경 가능 상위 경로: ${writable_parents}건, 상위 경로 추가 확인: ${parents_unverified}건"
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

    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}" pid
    if [[ -n "$target" ]]; then
        if pid="$(cubrid_installation_pid "$home" "$target")"; then
            evidence+=$'\n'"대상 DB $target: 서버 PID $pid, 설치 디렉터리와 실행 이미지 일치"
        else
            result="MANUAL"
            status="수동진단"
            summary="대상 DB의 로컬 서버 PID, 설치 디렉터리와 실행 이미지를 대조할 수 없습니다. 서비스 계정이나 프로세스 조회 권한으로 대상 호스트에서 확인하세요."
            evidence="대상 DB와 설치 경로의 귀속을 확인할 수 없습니다."
        fi
    fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "stat (CUBRID home, parent directories, conf, cubrid.conf, installed cubrid_broker.conf, cm.conf, cm.pass and cmdb.pass)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

dbms_check() {
    diagnose
}
dbms_run "$@"
