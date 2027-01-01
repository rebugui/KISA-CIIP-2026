#!/bin/bash

# U-04에서 분리 저장을 참조하는 로컬 계정만 대조한다.
check_empty_shadow() {
    local passwd="$1" shadow="$2" trusted="${3:-false}"
    local names name display rows="" count=0 malformed="" invalid=0 reason=""
    local label="shadow 비밀번호 칸이 빈 계정"
    if [[ ! -e "$shadow" && ! -L "$shadow" && -d "${shadow%/*}" && -x "${shadow%/*}" ]]; then
        command_result+=$'\n'"- $label: 대상 없음 ($shadow 파일 없음)"
        return 0
    elif [[ ! -e "$shadow" ]]; then reason="$shadow 존재 확인 실패"
    elif [[ ! -f "$shadow" ]]; then reason="$shadow 일반 파일 아님"
    elif [[ ! -r "$shadow" ]]; then reason="$shadow 읽기 권한 없음"
    elif [[ ! -f "$passwd" ]]; then reason="$passwd 일반 파일 확인 실패"
    elif [[ ! -r "$passwd" ]]; then reason="$passwd 읽기 권한 없음"
    elif ! names=$(command_exec LC_ALL=C awk -F: '
            FILENAME == ARGV[1] {
                if (NF == 7 && $1 != "" && $1 !~ /^[#+-]/ && $2 == "x") split_user[$1]=1
                next
            }
            !($1 in split_user) { next }
            NF == 1 && !bad[$1]++ { print $1 }
            # 판정 근거가 원본 출력에 남도록 shadow 행을 그대로 출력한다.
            NF >= 2 && $2 == "" && !seen[$1]++ { print $0 }
        ' "$passwd" "$shadow" 2>/dev/null); then
        reason="계정 파일 대조 실패"
    fi
    if [[ -n "$reason" ]]; then
        command_result+=$'\n'"- $label: 확인 불가 ($reason)"
        return 0
    fi
    while IFS= read -r name; do
        [[ -n "$name" ]] || continue
        ciip_display_name display "${name%%:*}"
        case "$name" in
            *:*) rows+=$'\n'"  - $display"; count=$((count+1)) ;;
            *) malformed+=$'\n'"  - $display"; invalid=$((invalid+1)) ;;
        esac
    done <<< "$names"
    command_result+=$'\n'"- $label: ${count}개$rows"
    if (( invalid )); then
        command_result+=$'\n'"- shadow 행 형식 확인 필요: ${invalid}개$malformed"
    fi
    if (( count )) && [[ "$trusted" == false && "$diagnosis_result" == GOOD ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/shadow의 비밀번호 칸이 빈 계정이 있습니다. 해당 계정의 인증 설정과 로그인 제한을 확인하세요."
    fi
}
