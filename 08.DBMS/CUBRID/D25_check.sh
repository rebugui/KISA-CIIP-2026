#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | CUBRID | D-25 | 주기적 보안 패치 및 벤더 권고 사항 적용

set -euo pipefail
# Use OS tools even when the installation being inspected appears first in PATH.
PATH=/usr/bin:/bin

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1


ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

# Read the vendor release and build records without executing installation tools.
cubrid_library_build() (
    local library=$1 pid=${2:-} ranges='' rows line offset value release='' numeric='' full='' release_offset=''
    local start end candidate='' magic full_offset='' scan_bytes=0
    [[ -f "$library" ]] && exec 3< "$library" || return 1
    command_ran "od -An -N 4 -tx1 $library"
    magic=$(od -An -N 4 -tx1 /proc/self/fd/3 2>/dev/null | tr -d '[:space:]')
    [[ "$magic" == 7f454c46 ]] || return 1
    if [[ -n "$pid" ]]; then
        [[ "/proc/self/fd/3" -ef "$library" ]] && cubrid_mapping_matches "/proc/$pid" "$library" || return 1
        ranges=$(LC_ALL=C awk -v file="$library" '
            function hex(s, n,i){ n=0; for(i=1;i<=length(s);i++) n=n*16+index("0123456789abcdef",substr(s,i,1))-1; return n }
            $2 ~ /^r[-]..$/ {
                split($1,a,"-"); start=hex($3); end=start+hex(a[2])-hex(a[1])
                for(i=1;i<=5;i++) sub(/^[^[:space:]]+[[:space:]]+/,"")
                if ($0==file) printf "%.0f %.0f\n",start,end
            }
        ' "/proc/$pid/maps" 2>/dev/null) && [[ -n "$ranges" ]] || return 1
        while read -r start end; do
            if (( end > scan_bytes )); then scan_bytes=$end; fi
        done <<< "$ranges"
    else
        scan_bytes=$(stat -Lc '%s' /proc/self/fd/3 2>/dev/null) || return 1
    fi
    [[ "$scan_bytes" =~ ^[1-9][0-9]*$ ]] || return 1
    command_ran "head -c $scan_bytes $library | grep -azboE (CUBRID 버전·빌드 문자열)"
    rows=$(head -c "$scan_bytes" <&3 | LC_ALL=C grep -azboE '^CUBRID [0-9]+(\.[0-9]+){1,2}$|^([0-9]+\.){3}[0-9]+(-[[:xdigit:]]+)?$' | tr '\000' '\n') || return 1
    local mapped='' readable
    while IFS= read -r line; do
        offset=${line%%:*}; value=${line#*:}
        [[ "$offset" =~ ^[0-9]+$ ]] || return 1
        if [[ -n "$ranges" ]]; then
            readable=''
            while read -r start end; do
                if (( start <= offset && offset + ${#value} < end )); then readable=yes; break; fi
            done <<< "$ranges"
            [[ -n "$readable" ]] || continue
        fi
        mapped+="$line"$'\n'
        case "$value" in
            'CUBRID '*)
                value=${value#CUBRID }
                [[ -z "$release" || "$release" == "$value" ]] || return 1
                release=$value; release_offset=$offset ;;
            *-*)
                [[ -z "$full" || "$full" == "$value" ]] || return 1
                full=$value; full_offset=$offset ;;
        esac
    done <<< "$rows"
    [[ -n "$release" ]] || return 1
    while IFS= read -r line; do
        offset=${line%%:*}; value=${line#*:}
        [[ "$value" == "$release".* && "$value" != *-* ]] || continue
        [[ -z "$candidate" || "$candidate" == "$value" ]] || return 1
        candidate=$value
        # Numeric release and build literals are adjacent in the vendor record.
        (( offset >= release_offset - 256 && offset <= release_offset + 256 )) || continue
        numeric=$value
    done <<< "$mapped"
    [[ -n "$numeric" && ( -z "$full" || "${full%-*}" == "$numeric" ) ]] || return 1
    if [[ -n "$full" ]]; then
        (( full_offset >= release_offset - 256 && full_offset <= release_offset + 256 )) || return 1
    fi
    [[ "/proc/self/fd/3" -ef "$library" ]] || return 1
    printf '%s\n' "${full:-$numeric}"
)

cubrid_engine_soname() {
    local file=$1 tag=$2
    if command -v readelf >/dev/null; then
        LC_ALL=C readelf -dW -- "$file" 2>/dev/null |
            awk -v tag="($tag)" '$2==tag && $NF ~ /^\[libcubrid\.so([.][0-9]+)*\]$/ {
                name=$NF; print substr(name,2,length(name)-2)
            }'
    elif command -v objdump >/dev/null; then
        LC_ALL=C objdump -p -- "$file" 2>/dev/null |
            awk -v tag="$tag" '$1==tag && $2 ~ /^libcubrid\.so([.][0-9]+)*$/ {print $2}'
    else
        return 1
    fi
}

cubrid_process_start() {
    LC_ALL=C awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ && $22 ~ /^[0-9]+$/ {print $22}' "/proc/$1/stat" 2>/dev/null
}

cubrid_running_build() {
    local home=$1 target=$2 library=$3 pids pid path ticks started boot hz stamp value build=''
    local changed modified needed soname
    pids=$(cubrid_installation_pid "$home" "$target") &&
        boot=$(awk '$1=="btime" {print $2}' /proc/stat) && hz=$(getconf CLK_TCK) || return 1
    [[ "$boot" =~ ^[0-9]+$ && "$hz" =~ ^[1-9][0-9]*$ ]] || return 1
    while IFS= read -r pid; do
        ticks=$(cubrid_process_start "$pid"); [[ "$ticks" =~ ^[0-9]+$ ]] || return 1
        command_ran "stat -Lc '%d:%i:%z:%y' -- $home/bin/cub_server $library"
        stamp=$(stat -Lc '%d:%i:%z:%y' -- "$home/bin/cub_server" "$library") || return 1
        started=$((boot + ticks / hz))
        for path in "$home/bin/cub_server" "$library"; do
            read -r changed modified < <(stat -Lc '%Z %Y' -- "$path" 2>/dev/null) || return 1
            [[ "$changed" =~ ^[0-9]+$ && "$modified" =~ ^[0-9]+$ ]] &&
                (( changed < started && modified < started )) || return 1
        done
        # A second engine library (also a deleted or replaced one) is ambiguous.
        command_ran "awk /proc/$pid/maps (libcubrid 매핑)"
        path=$(LC_ALL=C awk '
            {for(i=1;i<=5;i++) sub(/^[^[:space:]]+[[:space:]]+/,"")}
            /\/libcubrid\.so([.][0-9]+)*([[:space:]]+\(deleted\))?$/ {seen[$0]=1}
            END {for(path in seen) print path}
        ' "/proc/$pid/maps" 2>/dev/null)
        [[ "$path" == "$library" ]] || return 1
        needed=$(cubrid_engine_soname "$home/bin/cub_server" NEEDED) &&
            soname=$(cubrid_engine_soname "$library" SONAME) || return 1
        [[ "$needed" =~ ^libcubrid\.so([.][0-9]+)*$ && "$needed" == "$soname" &&
           "$home/lib/$soname" -ef "$library" ]] || return 1
        value=$(cubrid_library_build "$library" "$pid") || return 1
        [[ "$ticks" == "$(cubrid_process_start "$pid")" &&
           "$stamp" == "$(stat -Lc '%d:%i:%z:%y' -- "$home/bin/cub_server" "$library")" &&
           ( -z "$build" || "$value" == "$build" ) ]] || return 1
        build=$value
    done <<< "$pids"
    [[ -n "$build" && "$library" == "$(realpath "$home/lib/libcubrid.so" 2>/dev/null)" &&
       "$pids" == "$(cubrid_installation_pid "$home" "$target")" ]] || return 1
    printf '%s\n' "$build"
}

diagnose() {
    local home=${CUBRID:-} target=${CIIP_CUBRID_EVIDENCE_TARGET:-} approved=${CIIP_CUBRID_APPROVED_BUILD:-}
    local library evidence='' result=MANUAL status=수동진단
    local summary="실행 중인 대상 서버와 설치 경로의 실행 파일·엔진 라이브러리, 조회 권한 및 교체 이력을 확인하세요."
    if [[ "$home" == /* && "$home" != / ]] &&
            library=$(command_ran "realpath $home/lib/libcubrid.so"; realpath "$home/lib/libcubrid.so" 2>/dev/null) &&
        [[ "${library%/*}" == "${home%/}/lib" && -f "$library" ]]; then
        if evidence=$(cubrid_running_build "${home%/}" "$target" "$library"); then
            if [[ -z "$target" ]] && [[ "$OSTYPE" == linux* ]] && (( EUID != 0 )) && [[ -e /proc/self/status && ! -r /proc/1/status ]]; then
                summary="다른 계정의 프로세스를 볼 수 없는 /proc 환경입니다. 대상 DB를 지정하거나 전체 프로세스를 볼 수 있는 권한으로 다시 확인하세요."
            elif [[ "$approved" =~ ^[0-9]+(\.[0-9]+){3}(-[[:xdigit:]]+)?$ && "$evidence" == "$approved" ]]; then
                result=GOOD; status=양호
                summary="대상 서버가 사용하는 CUBRID 엔진 빌드가 기관 승인 빌드와 일치합니다."
            else
                summary="실행 중인 엔진 빌드를 공급사 보안 권고와 기관 승인 이력에 대조하여 패치 적용 여부를 확인하세요."
            fi
        elif [[ -z "$target" ]]; then
            evidence=$(cubrid_library_build "$library") || evidence=''
        fi
    fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "로컬 /proc 서버 PID·인수·설치 경로, 실행 파일과 매핑된 엔진 라이브러리의 장치·inode·빌드·변경 시각" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
}

dbms_check() {
    diagnose
}
dbms_run "$@"
