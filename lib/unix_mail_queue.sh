#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"

source "$(dirname "${BASH_SOURCE[0]}")/unix_sendmail_privacy.sh"

audit_unix_mail_queue() {
    local etc="$1" usr="$2" file metadata mode policy ls_flags
    ls_flags="$(unix_access_ls_flags)"
    local checked=0 violations=0 unknown=0 restricted=0 open=0
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="대상 메일 서버의 실제 큐 관리 권한을 확인하세요."
    command_executed="Sendmail PrivacyOptions와 postsuper·exiqgrep의 실행 권한 읽기 전용 조회"
    command_result=""

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && policy=$(read_sendmail_privacy_policy "$file" queue); then
            case "$policy" in
                restricted) restricted=$((restricted + 1)) ;;
                open) open=$((open + 1)) ;;
                *) unknown=$((unknown + 1)) ;;
            esac
            command_result+="Sendmail restrictqrun: ${policy}"$'\n'
        else
            unknown=$((unknown + 1))
            command_result+="Sendmail 설정 조회 불가"$'\n'
        fi
    done
    checked=$((checked + restricted + open))
    if (( open > 0 && restricted == 0 && unknown == 0 )); then
        violations=$((violations + open))
    elif (( restricted > 0 && open > 0 )); then
        unknown=$((unknown + 1))
    fi

    for file in "$usr/sbin/postsuper" "$usr/local/sbin/postsuper"                 "$usr/sbin/exiqgrep" "$usr/bin/exiqgrep" "$usr/local/sbin/exiqgrep" "$usr/local/bin/exiqgrep"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):[0-9]+$ ]]; then
            unknown=$((unknown + 1))
            command_result+="${file##*/} 권한 조회 불가"$'\n'
            continue
        fi
        mode="${BASH_REMATCH[1]}"
        checked=$((checked + 1))
        command_result+="${file##*/} 권한 ${mode}"$'\n'
        if (( (8#$mode & 0001) != 0 )); then
            if [[ "${file##*/}" == postsuper ]]; then
                unknown=$((unknown + 1))
                command_result+="Postfix 내부 관리자 검사를 확인해야 합니다."$'\n'
            else
                violations=$((violations + 1))
            fi
        elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
            unknown=$((unknown + 1))
            command_result+="${file##*/} 확장 권한 또는 조회 상태 추가 확인 필요"$'\n'
        fi
    done

    command_result+="확인 ${checked}건, 기준 미충족 ${violations}건, 추가 확인 필요 ${unknown}건"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="Sendmail 큐 실행 제한 또는 exiqgrep의 기타 사용자 실행 권한이 기준을 충족하지 않습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 기본 경로에서 메일 큐 관리 제한이 기준을 충족합니다."
    fi
}
