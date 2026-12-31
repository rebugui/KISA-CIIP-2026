#!/bin/bash
# Collect evidence visible to the current account without changing privileges.

redhat_limited_check() {
    local mode=$1 followup=$2 path details permission value
    local status=수동진단 result=MANUAL summary=$followup evidence="- 실행 유효 UID: $EUID"
    local pattern="" policy="" count
    local -a fields=()
    shift 2
    for path in "$@"; do
        if details=$(command_exec LC_ALL=C stat -Lc '%a %u:%g' -- "$path" 2>/dev/null); then
            permission='읽기 불가'
            if [[ -r "$path" ]]; then permission='읽기 가능'; fi
            if [[ -d "$path" ]]; then
                if [[ -x "$path" ]]; then permission+=', 탐색 가능'; else permission+=', 탐색 불가'; fi
            fi
            evidence+=$'\n'"- ${path}: 모드·UID:GID $details ($permission)"
        else
            evidence+=$'\n'"- ${path}: 메타데이터 확인 불가 (경로 부재 또는 접근 제한)"
        fi
    done

    # Show the declarations with their line numbers.
    case "$ITEM_ID" in
        U-01) pattern='^[[:space:]]*PermitRootLogin[[:space:]]'; policy=/etc/ssh/sshd_config ;;
        U-02) pattern='^[[:space:]]*(minlen|[duloc]credit)[[:space:]]*=[[:space:]]*-?[0-9]+'; policy=/etc/security/pwquality.conf ;;
        U-03) pattern='^[[:space:]]*auth[[:space:]].*pam_(faillock|tally2)[.]so'; policy=/etc/pam.d/system-auth ;;
        U-06) pattern='^[[:space:]]*auth[[:space:]].*pam_wheel[.]so'; policy=/etc/pam.d/su ;;
    esac
    if [[ -n "$policy" && -f "$policy" && -r "$policy" ]] &&
       count=$(command_exec LC_ALL=C awk -v pattern="$pattern" '$0 ~ pattern {row[++n]=NR "행 " $0} END {printf "%d건 (Include 및 실제 적용은 별도 확인)", n+0; for (i=1; i<=n; i++) printf "\n  %s", row[i]}' "$policy" 2>/dev/null); then
        evidence+=$'\n'"- ${policy}: 해당 지시자 선언 $(ciip_first_rows "$count" 1)"
    elif [[ -n "$policy" ]]; then
        evidence+=$'\n'"- ${policy}: 지시자 수 확인 불가 (파일 없음 또는 조회 실패)"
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
            if [[ -n "${fields[3]}" ]]; then evidence+=$'\n'"${fields[3]}"; fi
            if [[ "$mode" == shadow ]] && [[ -f /etc/shadow ]] &&
               command_exec LC_ALL=C awk -F: 'NF!=7 || !$1 || $3 !~ /^[0-9]+$/ {bad=1} END {exit (!NR || bad)}' /etc/passwd 2>/dev/null; then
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
    evidence+=$'\n- 확인 범위: 현재 계정으로 접근 가능한 자료'
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION" || return 1
    verify_result_saved "$ITEM_ID" || return 1
    show_diagnosis_complete "$ITEM_ID" "$result"
}
