#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : U-12
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
# @Severity    : 하
# @Title       : 세션 종료 시간 설정
# @Description : /etc/profile의 TMOUT과 csh autologout 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh" || exit 1

ITEM_ID="U-12"
ITEM_NAME="세션 종료 시간 설정"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 고의 또는 실수로 시스템에 계정이 접속된 상태로 방치됨을 차단하기 위함"
GUIDELINE_THREAT="Sessiontimeout 값이 설정되지 않을 경우, 유휴 시간 내 비인가자가 시스템에 접근하여 불필요한 내부 정보를 노출할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="Session Timeout이 600초(10분)이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="Session Timeout이 600초(10분)이하로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="600초(10분)동안 입력이 없는 경우 접속된 Session을 끊도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# TMOUT 대입 행을 읽는다. 결과: 숫자(마지막 대입), "unknown"(해석 불가), 빈 값(설정 없음)
read_tmout_setting() {
    command_exec LC_ALL=C awk '
        /^[ \t]*#/ { next }
        { sub(/[ \t]#.*/, "") }
        # &&나 ||로 끝난 줄의 다음 줄은 조건에 따라 실행된다.
        joined && /(^|[^A-Za-z0-9_])TMOUT=/ { bad=1 }
        NF { joined=($0 ~ /(&&|[|][|]|\\)[ \t]*$/) }
        # 조건문, 반복문, 함수 안의 값은 적용 여부를 정하지 않는다.
        /^[ \t]*(function[ \t]+[A-Za-z_]|[A-Za-z_][A-Za-z0-9_]*[ \t]*\(\))/ { body=1 }
        body && /(^|[^A-Za-z0-9_])TMOUT=/ { bad=1 }
        body {
            line=$0
            gsub(/[$][{][^}]*[}]/, "", line)
            opened+=gsub(/[{]/, "", line)
            closed+=gsub(/[}]/, "", line)
            if (opened > 0 && closed >= opened) body=opened=closed=0
        }
        /^[ \t]*(if|case|for|while|until)([ \t]|$)/ { depth++ }
        depth > 0 && /(^|[^A-Za-z0-9_])TMOUT=/ { bad=1 }
        /(^|[; \t])(fi|esac|done)([; \t]|$)/ { if (depth > 0) depth-- }
        /(^|[^A-Za-z0-9_])unset[ \t]+TMOUT/ { bad=1; next }
        !/(^|[^A-Za-z0-9_])TMOUT=/ { next }
        {
            line=$0
            sub(/^[ \t]*/, "", line)
            sub(/^(export|readonly|typeset([ \t]+-[A-Za-z]+)?)[ \t]+/, "", line)
            if (line !~ /^TMOUT=/) { bad=1; next }
            sub(/^TMOUT=/, "", line)
            if (!match(line, /^([0-9]+|"[0-9]+")/)) { bad=1; next }
            number=substr(line, 1, RLENGTH)
            rest=substr(line, RLENGTH+1)
            if (rest !~ /^[ \t]*(;.*)?$/ || rest ~ /TMOUT=/) { bad=1; next }
            gsub(/"/, "", number)
            value=number
        }
        END { if (bad) print "unknown"; else print value }
    ' "$1" 2>/dev/null
}

diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local newline=$'\n'

    # 진단 로직 구현
    # TMOUT 또는 /etc/profile 설정 확인
    # GOOD: TMOUT이 600초(10분) 이하로 설정됨
    # VULNERABLE: TMOUT 미설정 또는 600초 초과

    local is_secure=false
    local config_details=""
    local tmout_value=""

    # 1) /etc/profile에서 TMOUT 설정 확인
    local read_failed=false
    if [ -e /etc/profile ]; then
        if ! tmout_value=$(read_tmout_setting /etc/profile); then
            read_failed=true
        elif [ "$tmout_value" = unknown ]; then
            read_failed=true
        elif [ -n "$tmout_value" ]; then
            config_details="/etc/profile TMOUT: ${tmout_value}초"
        fi
    fi

    # 점검자 세션의 TMOUT과 개인 .profile은 시스템 설정의 근거로 쓰지 않는다.
    # 최종 판정
    if [ -n "$tmout_value" ] && [ "$tmout_value" -ge 1 ] 2>/dev/null &&
       [ "$tmout_value" -le 600 ] 2>/dev/null; then
        is_secure=true
    fi

    # 최종 판정
    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="세션 종료시간 적절하게 설정됨 (${config_details})"
        command_result="- ${config_details}"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        if [ -z "$tmout_value" ]; then
            inspection_summary="세션 종료시간(TMOUT) 미설정 - 600초(10분) 이하로 설정 권장"
            command_result="- /etc/profile TMOUT: 미설정"
        else
            inspection_summary="세션 종료시간 부적절 (${config_details}) - 600초(10분) 이하 권장"
            command_result="- ${config_details}"
        fi
        command_exec grep 'TMOUT' /etc/profile >/dev/null 2>&1 || true
    fi

    # echo ""
    # echo "진단 결과: ${status}"
    # echo "판정: ${diagnosis_result}"
    # echo "설명: ${inspection_summary}"
    # echo ""

    if [ "$read_failed" = true ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="시스템 프로파일을 읽지 못했거나 TMOUT 설정값을 해석할 수 없습니다. 설정을 직접 확인하세요."
        command_result="- /etc/profile TMOUT: 확인 불가"
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    # csh 계열 로그인 계정은 TMOUT이 아니라 autologout(분)을 사용한다.
    if [[ "$read_failed" == false ]]; then
        local csh_users="" csh_valid=false csh_file csh_values="" csh_value csh_problem="" csh_unknown=false
        local shell_scope="" csh_conflict="" csh_blind=""
        if [ ! -r /etc/passwd ] ||
           ! shell_scope=$(command_exec awk -F: '
                NF != 7 || $1 == "" || $1 ~ /^[+-]/ { other=1; next }
                $7 ~ /\/t?csh$/ { names=names $1 " "; next }
                $7 !~ /\/(false|nologin)$/ { other=1 }
                END { print (other ? "mixed:" : "csh:") names }
           ' /etc/passwd 2>/dev/null); then
            [[ "$diagnosis_result" != GOOD ]] || csh_unknown=true
        elif [[ "$diagnosis_result" == GOOD || "$shell_scope" == csh:* ]]; then
            csh_users="${shell_scope#*:}"
        fi
        if [ -n "$csh_users" ]; then
            if [[ "$shell_scope" == csh:* ]]; then
                command_result="- TMOUT: 적용 대상 셸 없음"
            fi
            for csh_file in /etc/csh.cshrc /etc/csh.login /etc/.login; do
                [ -e "$csh_file" ] || continue
                if ! csh_value=$(command_exec awk '
                    { sub(/#.*/, "") }
                    # 닫힌 블록 뒤의 값은 그대로 적용된다. exit와 goto 뒤는 정하지 않는다.
                    /(^|[[:space:])])(exit|goto)([[:space:](;]|$)/ { stop=1 }
                    /^[[:space:]]*(if.*[[:space:])]then|(switch|foreach|while)([[:space:](].*)?)[[:space:]]*$/ { depth++ }
                    /^[[:space:]]*(endif|endsw|end)[[:space:]]*$/ { if (depth > 0) depth-- }
                    { guarded=(depth > 0 || stop) }
                    /^[[:space:]]*unset[[:space:]]+autologout[[:space:]]*$/ {
                        if (guarded) bad=1
                        value="0"; next
                    }
                    /^[[:space:]]*set[[:space:]]+autologout[[:space:]]*=[[:space:]]*[0-9]+[[:space:]]*;?[[:space:]]*$/ {
                        if (guarded) bad=1
                        sub(/^[^=]*=[[:space:]]*/, "")
                        sub(/[[:space:];].*/, "")
                        value=$0; next
                    }
                    /autologout/ { bad=1 }
                    END { if (bad) print "unknown"; else if (value != "") print value }
                ' "$csh_file" 2>/dev/null); then
                    csh_unknown=true
                    continue
                fi
                csh_values="${csh_values} ${csh_value}"
                csh_value=$(unix_startup_includes "$csh_file" "autologout" "^[ \t]*set[ \t]+autologout")
                if [[ -n "$csh_value" && -z "$(grep -v '^?' <<< "$csh_value")" ]]; then
                    csh_blind="${csh_value//$'\n'/, }"
                elif [[ -n "$csh_value" ]]; then
                    csh_unknown=true
                    csh_value="${csh_value//\?/}"
                    csh_conflict=" (autologout을 바꿀 수 있는 다른 파일: ${csh_value//$'\n'/, })"
                fi
            done
            for csh_value in $csh_values; do
                if [[ ! "$csh_value" =~ ^[0-9]+$ ]]; then
                    csh_unknown=true
                elif (( 10#$csh_value < 1 || 10#$csh_value > 10 )); then
                    csh_problem="autologout ${csh_value}"
                else
                    csh_valid=true
                fi
            done
            # 파일마다 값이 다르면 어느 값이 적용되는지 정하지 않는다.
            if [[ "$csh_valid" == true && -n "$csh_problem" ]]; then
                csh_unknown=true
                csh_conflict=" (파일마다 값이 다름:${csh_values//$'\n'/ })"
            fi
            [ -n "${csh_values// /}" ] || csh_problem="autologout 미설정"
            # 대상을 정할 수 없는 줄은 양호만 막는다.
            if [[ -n "$csh_blind" && -z "$csh_problem" && "$csh_unknown" == false ]]; then
                csh_unknown=true
                csh_conflict=" (${csh_blind//\?/})"
            fi
            command_result+="${newline}- csh 계정: ${csh_users% }"
            if [[ "$csh_unknown" == true ]]; then
                command_result+="${newline}- autologout(분): 확인 불가${csh_conflict:- (설정 조회 또는 해석 실패)}"
            elif [[ -n "${csh_values// /}" ]]; then
                command_result+="${newline}- autologout(분): ${csh_values# }"
            else
                command_result+="${newline}- autologout(분): 설정 없음"
            fi
        fi
        if [ "$csh_unknown" = true ]; then
            [[ -n "$csh_users" ]] || command_result+="${newline}- csh 계정: 확인 불가 (/etc/passwd 조회 실패)"
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="csh 사용 계정 또는 autologout 설정을 확인하지 못함"
        elif [ -n "$csh_problem" ]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="csh 로그인 계정(${csh_users% })의 자동 종료 설정이 기준(10분 이하)에 맞지 않음: ${csh_problem}"
        elif [[ -n "$csh_users" && "$shell_scope" == csh:* ]]; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="로그인 셸이 모두 csh 계열이고 자동 종료 설정이 10분 이하입니다."
        fi
    fi
    audit_unix_timeout_includes /etc/profile
    if [[ "$diagnosis_result" == GOOD ]]; then audit_unix_personal_timeouts /etc/passwd; fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"


    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
