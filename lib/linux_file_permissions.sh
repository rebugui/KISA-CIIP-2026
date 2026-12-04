#!/bin/bash
# Compare an audited file mode to the allowed permission bits.

audit_linux_world_writable() {
    local root device counts complete=true
    local files=0 directories=0 sticky=0
    local -a roots=()
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="지정한 범위의 전체 사용자 쓰기 가능 항목을 모두 확인할 수 없습니다."
    command_executed="find -xdev로 기타 사용자 쓰기 비트가 있는 파일 및 디렉터리 집계"

    if (( $# == 0 )); then
        collect_linux_local_scan_roots || complete=false
    fi
    for root in "$@"; do
        if [[ "$root" == /* && -d "$root" && ! -L "${root%/}" ]]; then
            roots+=("$root")
        else
            complete=false
        fi
    done

    for root in "${roots[@]}"; do
        if ! device="$(stat -Lc '%d' -- "$root" 2>/dev/null)"; then
            complete=false
            continue
        fi
        if ! counts="$(find -H "$root" -xdev -perm -0002 \( -type f -o -type d \) -printf '%D:%y:%m\n' 2>/dev/null |
            awk -F: -v device="$device" '
                "d" $1 != "d" device { next }
                $2 == "f" { files++; next }
                $2 == "d" && $3 ~ /^[1357][0-7][0-7][0-7]$/ { sticky++; next }
                $2 == "d" { directories++ }
                END { printf "%d:%d:%d", files, directories, sticky }
            ')"; then
            complete=false
        fi
        if [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
            files=$((files + 10#${BASH_REMATCH[1]}))
            directories=$((directories + 10#${BASH_REMATCH[2]}))
            sticky=$((sticky + 10#${BASH_REMATCH[3]}))
        else
            complete=false
        fi
    done
    command_result="검색 경로 ${#roots[@]}개, 전체 사용자 쓰기 가능 파일 ${files}개, 디렉터리 ${directories}개, sticky 디렉터리 ${sticky}개, 검색 완료 ${complete}"
    if [[ "$complete" == true ]]; then
        if (( files == 0 && directories == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="검색 범위에서 전체 사용자 쓰기 가능 파일 및 sticky 비트 없는 쓰기 가능 디렉터리가 없습니다."
        else
            inspection_summary="전체 사용자 쓰기가 허용된 파일과 디렉터리의 설정 사유를 승인 내역과 대조하세요."
        fi
    fi
}

audit_linux_root_file() {
    local file="$1" allowed="$2" allow_service_owners="${3:-false}"
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="${file}의 소유자와 권한을 확인할 수 없습니다."
    command_result=""
    local metadata listing
    command_executed="stat -L -c '%u:%a:%U' ${file}"
    if [[ -f "$file" ]] &&
       metadata="$(stat -Lc '%u:%a:%U' -- "$file" 2>/dev/null)" &&
       [[ "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
        local owner="${BASH_REMATCH[1]}" mode="${BASH_REMATCH[2]}" name="${BASH_REMATCH[3]}"
        command_result="${file} 소유자 UID ${owner} (${name}), 권한 ${mode}"
        if { [[ "$owner" == 0 ]] || [[ "$allow_service_owners" == true && "$name" =~ ^(bin|sys)$ ]]; } && (( (8#$mode & ~(8#$allowed)) == 0 )); then
            if ! listing="$(LC_ALL=C ls -ldL -- "$file" 2>/dev/null)" ||
                [[ "${listing:10:1}" != " " && "${listing:10:1}" != "." ]]; then
                command_result+=" / 확장 ACL 또는 권한 표시 확인 필요"
                inspection_summary="${file}의 유효 접근 권한을 확인하세요."
                return 0
            fi
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="${file} 소유자가 허용되며 권한이 ${allowed}의 허용 비트 범위에 있습니다."
        else
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="${file} 소유자가 허용되지 않거나 ${allowed}의 허용 비트 범위를 벗어났습니다."
        fi
    fi
}
