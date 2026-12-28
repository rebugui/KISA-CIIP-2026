#!/bin/bash
# Collect evidence visible to the current account without changing privileges.

redhat_limited_check() {
    local mode=$1 followup=$2 path details permission value
    local status=수동진단 result=MANUAL summary=$followup evidence="실행 유효 UID $EUID"
    local commands='유효 UID, 지정 경로의 stat 및 현재 계정의 접근 범위 확인'
    local pattern="" policy="" count
    local -a fields=()
    shift 2
    for path in "$@"; do
        if details=$(command_ran "stat -Lc '%a %u:%g' -- $path"; LC_ALL=C stat -Lc '%a %u:%g' -- "$path" 2>/dev/null); then
            permission='읽기 불가'
            if [[ -r "$path" ]]; then permission='읽기 가능'; fi
            if [[ -d "$path" ]]; then
                if [[ -x "$path" ]]; then permission+=', 탐색 가능'; else permission+=', 탐색 불가'; fi
            fi
            evidence+=$'\n'"${path}: 모드·UID:GID $details ($permission)"
        else
            evidence+=$'\n'"${path}: 메타데이터 미확인 (경로 부재 또는 접근 제한)"
        fi
    done

    # Record only counts, never PAM arguments, credentials or community strings.
    case "$ITEM_ID" in
        U-01) pattern='^[[:space:]]*PermitRootLogin[[:space:]]'; policy=/etc/ssh/sshd_config ;;
        U-02) pattern='^[[:space:]]*(minlen|[duloc]credit)[[:space:]]*=[[:space:]]*-?[0-9]+'; policy=/etc/security/pwquality.conf ;;
        U-03) pattern='^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)[.]so'; policy=/etc/pam.d/system-auth ;;
        U-06) pattern='^[[:space:]]*auth[[:space:]].*pam_wheel[.]so'; policy=/etc/pam.d/su ;;
    esac
    if [[ -n "$policy" && -f "$policy" && -r "$policy" ]] &&
       count=$(command_ran "awk (해당 지시자 수 집계) $policy"; LC_ALL=C awk -v pattern="$pattern" '$0 ~ pattern {n++} END {print n+0}' "$policy" 2>/dev/null); then
        evidence+=$'\n'"${policy}: 해당 지시자 선언 ${count}건 (Include 및 실제 적용은 별도 확인)"
        commands+="; awk로 ${policy}의 해당 지시자 수 집계"
    fi

    # Some root-only checks inspect the root session or assume an inaccessible
    # configuration is absent. Their conclusions and error-derived defaults
    # are unsuitable as evidence for another account.
    if [[ "$mode" != files ]]; then
        # Reuse the item's read-only collection. Only the report arguments cross
        # the subshell boundary. This prevents a partial report or a second prompt.
        while IFS= read -r -d '' value; do fields+=("$value"); done < <(
            save_dual_result() { printf '%s\0' "$3" "$4" "$5" "$6" "$7" >&3; }
            verify_result_saved() { :; }
            diagnose 3>&1 >/dev/null 2>&1
        )
        if (( ${#fields[@]} == 5 )); then
            if [[ -n "${fields[3]}" ]]; then evidence+=$'\n'"현재 계정에서 조회한 결과: ${fields[3]}"; fi
            commands+="; ${fields[4]}"
            if [[ "$mode" == shadow ]] && [[ -f /etc/shadow ]] &&
               { command_ran "awk -F: (필드 형식 확인) /etc/passwd"; LC_ALL=C awk -F: 'NF!=7 || !$1 || $3 !~ /^[0-9]+$/ {bad=1} END {exit (!NR || bad)}' /etc/passwd 2>/dev/null; }; then
                mode=local
            fi
            if [[ "$mode" == local ||
                  ( "$mode" == observed && "${fields[1]}" == VULNERABLE ) ]]; then
                case "${fields[1]}" in
                    GOOD|VULNERABLE) status=${fields[0]}; result=${fields[1]}; summary=${fields[2]} ;;
                esac
            fi
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "$commands" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION" || return 1
    verify_result_saved "$ITEM_ID" || return 1
    show_diagnosis_complete "$ITEM_ID" "$result"
}
