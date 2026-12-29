#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-30
# @Category    : Unix Server
# @Platform    : RedHat
# @Severity    : 중
# @Title       : UMASK 설정 관리
# @Description : UMASK 022 또는 027 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-30"
ITEM_NAME="UMASK 설정 관리"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="잘못 설정된 UMASK 값으로 인해 신규 파일에 대한 권한이 과도하게 부여되는 것을 방지하기 위함"
GUIDELINE_THREAT="잘못 설정된 UMASK로 인해 파일 및 디렉터리 생성 시 과도한 권한이 부여되어 무단 액세스 및 데이터 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="UMASK 값이 022 이상으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="UMASK 값이 022 미만으로 설정된 경우"
GUIDELINE_REMEDIATION="설정 파일에 UMASK 값을 022로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="전역 UMASK와 대상 로그인 세션의 적용값을 확인하세요."
    local command_result="- UMASK: 확인 불가 (시작 파일이 없거나 조회 실패)" command_executed=""
    local files=() file output value context uid_min uid home shell invalid=0 safe=0 weak=0
    local -A reviewed_homes=()
    local account display location index row weak_list="" invalid_list=""
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        invalid=$((invalid + 1))
        invalid_list+=$'\n  - /etc/profile.d (목록 확인 불가)'
    fi
    for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/csh.cshrc /etc/csh.login /etc/login.defs /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
        [[ -f "$file" ]] && files+=("$file")
    done

    uid_min="$(command_exec awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"
    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r account _ uid _ _ home shell || [[ -n "$uid$home$shell" ]]; do
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]+$ ]]; then
                invalid=$((invalid + 1))
                ciip_display_name display "$account ($home)"
                invalid_list+=$'\n'"  - $display (UID 확인 불가)"
                continue
            fi
            if (( 10#$uid != 0 && 10#$uid < 10#$uid_min )); then
                case "${shell##*/}" in
                    ''|sh|bash|rbash|dash|ash|ksh|zsh|csh|tcsh|fish) ;;
                    *) continue ;;
                esac
            fi
            if [[ "$home" != /* || ! -d "$home" || ! -x "$home" ]]; then
                invalid=$((invalid + 1))
                ciip_display_name display "$account ($home)"
                invalid_list+=$'\n'"  - $display (홈 확인 불가)"
                continue
            fi
            [[ -z "${reviewed_homes[$home]+set}" ]] || continue
            reviewed_homes["$home"]=1
            for file in "$home"/.bash_profile "$home"/.bash_login "$home"/.profile "$home"/.bashrc "$home"/.kshrc "$home"/.cshrc "$home"/.login; do
                [[ -f "$file" ]] && files+=("$file")
            done
        done < <(ciip_account_list passwd /etc/passwd homes)
    else
        invalid=$((invalid + 1))
        invalid_list+=$'\n  - /etc/passwd (읽기 불가)'
    fi

    # 파일명에 개행이 있어도 한 설정이 한 행이 되도록 인자 번호로 위치를 전달한다.
    if (( ${#files[@]} )) &&
       output="$(command_exec awk '
            BEGIN { for (i=1; i<ARGC; i++) pos[ARGV[i]]=i-1 }
            function emit(v) { print pos[FILENAME] ":" FNR ":" v }
            { sub(/#.*/, "") }
            # 기본 셸의 0 보정은 독립적인 UMASK 설정 근거로 세지 않는다.
            FILENAME == "/etc/bashrc" && /^[[:space:]]*\[ `umask` -eq 0 \] && umask 022[[:space:]]*$/ { next }
            !guard && FILENAME == "/etc/csh.cshrc" && /^[[:space:]]*if \( `umask` == 0 \) then[[:space:]]*$/ {
                guard=FNR
                next
            }
            guard {
                if (FILENAME == "/etc/csh.cshrc" && FNR == guard+1 && $0 ~ /^[[:space:]]*umask 022[[:space:]]*$/) next
                if (FILENAME != "/etc/csh.cshrc" || FNR != guard+2 || $0 !~ /^[[:space:]]*endif[[:space:]]*$/)
                    print pos["/etc/csh.cshrc"] ":" guard ":unknown"
                guard=0
            }
            END { if (guard) print pos["/etc/csh.cshrc"] ":" guard ":unknown" }
            FILENAME == "/etc/login.defs" && $1 == "UMASK" {
                emit(NF == 2 ? $2 : "unknown")
                next
            }
            FILENAME ~ /vsftpd[.]conf$/ {
                line=$0
                gsub(/[[:space:]]/, "", line)
                if (line ~ /^local_umask=/) { sub(/^[^=]*=/, "", line); emit(line == "" ? "unknown" : line) }
                next
            }
            FILENAME != "/etc/login.defs" && $1 == "export" && NF == 2 && $2 == "umask" { next }
            FILENAME != "/etc/login.defs" && $1 == "umask" {
                emit(NF == 2 ? $2 : "unknown")
                next
            }
            FILENAME != "/etc/login.defs" && /(^|[^[:alnum:]_])umask([^[:alnum:]_]|$)/ { emit("unknown") }
       ' "${files[@]}" 2>/dev/null)"; then
        while IFS= read -r row; do
            [[ -n "$row" ]] || continue
            index=${row%%:*}
            row=${row#*:}
            value=${row#*:}
            ciip_display_name location "${files[index]}:${row%%:*}"
            if [[ ! "$value" =~ ^[0-7]{1,4}$ ]] || (( 8#$value > 0777 )); then
                invalid=$((invalid + 1))
                invalid_list+=$'\n'"  - $location (UMASK 해석 불가)"
            elif (( (8#$value & 0022) == 0022 )); then
                safe=$((safe + 1))
            else
                weak=$((weak + 1))
                weak_list+=$'\n'"  - $location (UMASK $value)"
            fi
        done <<< "$output"
        context="$(command_exec umask)"
        command_result="- 진단 프로세스 UMASK: $context"$'\n'"- 그룹·기타 쓰기 차단: ${safe}건"
        command_result+=$'\n'"- 그룹·기타 쓰기 미차단: ${weak}건$weak_list"
        command_result+=$'\n'"- 해석 또는 접근 불가: ${invalid}건$invalid_list"
        if (( invalid == 0 && weak > 0 && safe == 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="확인한 UMASK 설정에서 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
        elif (( invalid == 0 && safe > 0 && weak == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 UMASK 설정이 그룹과 기타 사용자의 쓰기 권한을 차단합니다."
        fi
    fi

    # 사용자 파일만으로는 다른 계정의 적용값을 알 수 없으므로 전역 설정이 있어야 양호다.
    if [[ "$diagnosis_result" == GOOD ]] &&
       ! command_exec grep -Eq '^[[:space:]]*umask[[:space:]]' /etc/profile /etc/profile.d/*.sh 2>/dev/null &&
       ! command_exec grep -Eq '^[[:space:]]*UMASK[[:space:]]' /etc/login.defs 2>/dev/null; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="전역 UMASK 설정이 확인되지 않아 계정별 로그인 세션의 적용값을 확인해야 합니다."
    fi
    ciip_account_gate --homes /etc/passwd passwd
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

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
