#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"

audit_unix_nfs_access() {
    local platform="$1" config="$2" table="${3-}"
    local file result reported="" configured=0 violations=0 unknown=0 live="조회 불가"
    local policy_files=("$config")
    if [[ "$platform" == Solaris ]]; then
        policy_files+=("$table")
    fi

    for file in "${policy_files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        audit_unix_root_file "$file" 0644
        case "$diagnosis_result" in
            VULNERABLE) violations=$((violations + 1)) ;;
            MANUAL) unknown=$((unknown + 1)) ;;
        esac
        reported+="$command_result"$'\n'
    done
    if [[ -e "$config" || -L "$config" ]]; then
        if [[ -f "$config" ]] &&
           result=$(awk '{ sub(/#.*/, "") } /[^[:space:]]/ { n++ } END { print n+0 }' "$config" 2>/dev/null); then
            configured="$result"
        else
            unknown=$((unknown + 1))
        fi
    fi

    case "$platform" in
        AIX)
            command_executed="NFS 설정 파일 메타데이터 및 옵션 없는 exportfs 목록 조회"
            if result=$(LC_ALL=C exportfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            fi
            ;;
        HP-UX)
            command_executed="NFS 설정 파일 메타데이터 및 xtab 공유 목록 조회"
            if [[ -f "$table" ]] &&
               result=$(awk '!/^[[:space:]]*([#]|$)/ { n++ } END { print n+0 }' "$table" 2>/dev/null); then
                live="${result}건"
            fi
            ;;
        Solaris)
            command_executed="dfstab·sharetab 메타데이터 및 share -F nfs 목록 조회"
            if result=$(LC_ALL=C share -F nfs 2>/dev/null | awk 'NF { n++ } END { print n+0 }'); then
                live="${result}건"
            fi
            ;;
    esac

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="설정 및 실행 공유를 승인된 디렉터리·클라이언트·권한과 대조하세요."
    command_result="설정 선언 ${configured}건, 실행 공유 ${live}, 파일 권한 위반 ${violations}건, 설정 조회 불가 ${unknown}건"
    if [[ -n "$reported" ]]; then
        command_result+=$'\n'"${reported%$'\n'}"
    fi
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="NFS 설정 파일이 소유자 또는 0644 권한 기준을 충족하지 않습니다."
    fi
}
