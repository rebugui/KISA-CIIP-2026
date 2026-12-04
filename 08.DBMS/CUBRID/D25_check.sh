#!/bin/bash
# KISA CIIP 2026 | CUBRID | D-25 | 주기적 보안 패치 및 벤더 권고 사항 적용

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1


ITEM_ID="D-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함"
GUIDELINE_THREAT="안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="보안 패치가 적용된 버전을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="보안 패치가 적용되지 않는 버전을 사용하는 경우"
GUIDELINE_REMEDIATION="보안 패치가 적용된 버전으로 업데이트"

running_build_matches() {
    local home="$1" release="$2" servers line name pid executable binary inode found=0
    local target="${CIIP_CUBRID_EVIDENCE_TARGET:-}" target_seen=0 host
    if [[ -n "$target" ]]; then
        [[ "$target" == "$DBMS_TARGET" ]] || return 1
        if [[ "$target" == *@* ]]; then
            host="${target#*@}"
            [[ "$host" == localhost || "$host" == 127.0.0.1 || "$host" == "$(uname -n)" ]] || return 1
        fi
        target="${target%%@*}"
    fi
    local seen_names=" " seen_pids=" " header_seen=false trailing_header=false
    local pattern='^[[:blank:]]*Server[[:blank:]]+([^[:space:]]+)[[:blank:]]+\(rel[[:blank:]]+([^,]+),[[:blank:]]+pid[[:blank:]]+([1-9][0-9]*)\)[[:space:]]*$'
    binary="$(realpath "$home/bin/cub_server" 2>/dev/null)" &&
        [[ -f "$binary" ]] &&
        servers="$(LC_ALL=C "$home/bin/cubrid" server status 2>&1)" || return 1
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        [[ "$trailing_header" == false ]] || return 1
        if [[ "$line" =~ ^[[:blank:]]*@[[:blank:]]+cubrid[[:blank:]]+server[[:blank:]]+status[[:space:]]*$ ]]; then
            [[ "$header_seen" == false ]] || return 1
            header_seen=true
            # Older clients can print the command header after the server rows.
            if (( found )); then
                trailing_header=true
            fi
            continue
        fi
        [[ "$line" =~ $pattern && "${BASH_REMATCH[2]}" == "$release" ]] || return 1
        name="${BASH_REMATCH[1]}" pid="${BASH_REMATCH[3]}"
        [[ "$seen_names" != *" $name "* && "$seen_pids" != *" $pid "* ]] || return 1
        seen_names+="$name "
        seen_pids+="$pid "
        if [[ ! "/proc/$pid/exe" -ef "$binary" ]]; then
            executable="$(readlink "/proc/$pid/exe" 2>/dev/null)" || return 1
            [[ "$executable" == /run/rosetta/rosetta &&
               "/proc/$pid/root$binary" -ef "$binary" ]] || return 1
            inode="$(stat -Lc '%i' -- "$binary" 2>/dev/null)" || return 1
            awk -v inode="$inode" -v binary="$binary" '
                $2 ~ /^..x/ && ("i" $5) == ("i" inode) {
                    for (i=1; i<=5; i++) sub(/^[^[:space:]]+[[:space:]]+/, "")
                    if ($0 == binary) found=1
                }
                END { exit !found }
            ' "/proc/$pid/maps" 2>/dev/null || return 1
        fi
        [[ "$name" != "$target" ]] || target_seen=1
        found=1
    done <<< "$servers"
    (( found )) && { [[ -z "$target" ]] || (( target_seen )); }
}

diagnose() {
    local home="${CUBRID:-}" output line evidence=""
    local approved="${CIIP_CUBRID_APPROVED_BUILD:-}" release="" candidate_release candidate_build
    local result="MANUAL" status="수동진단"
    local summary="CUBRID 설치 경로를 확인하고 cubrid_rel로 대상 인스턴스의 설치 버전과 빌드를 확인하세요."
    local release_pattern='^CUBRID[[:blank:]]+([0-9]+(\.[0-9]+){1,2})([[:blank:]]+\(([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(-[[:xdigit:]]+)?)\))?([[:blank:]]|$)'

    if [[ "$home" == /* && "$home" != / && -x "${home%/}/bin/cubrid_rel" ]] &&
        output="$(LC_ALL=C "${home%/}/bin/cubrid_rel" 2>/dev/null)"; then
        while IFS= read -r line; do
            [[ "$line" =~ $release_pattern ]] || continue
            candidate_release="${BASH_REMATCH[1]}"
            candidate_build="${BASH_REMATCH[4]:-$candidate_release}"
            if [[ -n "$evidence" && ( "$candidate_release" != "$release" || "$candidate_build" != "$evidence" ) ]]; then
                evidence=""
                summary="서로 다른 CUBRID 설치 버전 또는 빌드가 조회됐습니다. 적용 중인 설치 경로를 확인하세요."
                break
            fi
            release="$candidate_release"
            evidence="$candidate_build"
        done <<< "$output"
        if [[ -n "$evidence" ]]; then
            summary="설치 빌드를 CUBRID 릴리스 노트 및 보안 권고와 대조해 해당 보안 패치의 적용 여부를 확인하세요."
            if [[ "$approved" =~ ^[0-9]+(\.[0-9]+){3}(-[[:xdigit:]]+)?$ && "$release" != "$evidence" ]]; then
                if ! running_build_matches "${home%/}" "$release"; then
                    summary="지정한 대상이 로컬에서 실행 중인 CUBRID 서버인지, 조회한 설치 빌드의 실행 파일을 사용하는지 확인하세요."
                elif [[ "$evidence" == "$approved" ]]; then
                    result="GOOD" status="양호"
                    summary="실행 중인 CUBRID 서버가 기관의 승인 빌드를 사용합니다."
                else
                    result="VULNERABLE" status="취약"
                    summary="실행 중인 CUBRID 서버 빌드가 기관의 승인 빌드와 일치하지 않습니다."
                fi
            fi
        fi
    fi

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "cubrid_rel and running CUBRID executable metadata" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

dbms_check() {
    diagnose
}
dbms_run "$@"
