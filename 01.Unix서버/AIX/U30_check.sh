#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-30
# @Category    : Unix Server
# @Platform    : AIX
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

unix_umask_candidates() {
    command_exec LC_ALL=C awk -v login_defaults="$2" '
        /^[[:space:]]*#/ { next }
        {
            sub(/[[:space:]]+#.*/, "")
            sub(/^[[:space:]]+/, "")
            sub(/[[:space:]]+$/, "")
        }
        /^export[[:space:]]+umask;?$/ { next }
        login_defaults {
            if ($0 ~ /^UMASK[[:space:]]*=/) {
                sub(/^UMASK[[:space:]]*=[[:space:]]*/, "")
                if ($0 ~ /^[0-7]+$/) print
                else print "unknown"
            }
            next
        }
        # &&나 ||로 끝난 줄의 다음 줄은 조건에 따라 실행된다.
        joined && length($0) { joined=0; if ($0 ~ /umask/) complex=1 }
        /(&&|[|][|])$/ { joined=1 }
        # 단순 디렉터리 검사와 PATH 대입만 있는 닫힌 블록을 구분한다.
        !found && !phase && /^if[[:space:]]+(test[[:space:]]+-d[[:space:]]+\/[-[:alnum:]_.\/]+|\[[[:space:]]+-d[[:space:]]+\/[-[:alnum:]_.\/]+[[:space:]]+\]);[[:space:]]*then$/ {
            phase=1
            next
        }
        phase && !length($0) { next }
        phase==1 && /^(export[[:space:]]+)?PATH=(\/[-[:alnum:]_.\/:]+:\$PATH|\$PATH:\/[-[:alnum:]_.\/:]+)$/ {
            phase=2
            next
        }
        phase==2 && $0=="fi" { phase=0; closed=1; next }
        phase { complex=1; phase=0 }
        /(^|[[:space:];])(exit|return|exec)([[:space:];]|$)/ { stop=1 }
        /(^|[^[:alnum:]_])umask([^[:alnum:]_]|$)/ {
            found = 1
            if ($0 ~ /^umask[[:space:]]+[0-7]+$/) print $2
            else print "unknown"
            if (closed && $2 !~ /^0?[0-7]?[2367][2367]$/) complex=1
        }
        /(^|[[:space:];])(if|for|while|until|case|select|function)([[:space:];]|$)|[{}()]|<<|\\$/ {
            complex = 1
        }
        END { if (found && (complex || phase || (closed && stop))) print "unknown" }
    ' "$1"
}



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


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # 진단 로직 구현
    # UMASK 022 또는 027 확인

    local is_secure=false
    local umask_details=""
    local config_files_checked=0

    # Capture raw grep output for all umask settings
    command_exec grep -h 'umask' /etc/profile /etc/bash.bashrc /root/.bashrc >/dev/null 2>&1 || true

    # UMASK 설정 확인 대상 파일 목록
    local inspected_profiles=$'\n'
    local umask_files=(
        "/etc/profile.d/*.sh"
        "/etc/profile"
        "/etc/bash.bashrc"
        "/root/.bashrc"
        "/root/.profile"
        "/etc/default/login"
        "/etc/security/user"
    )

    # 로그인 계정의 시작 파일이 UMASK를 다시 바꿀 수 있다.
    local global_files=${#umask_files[@]} global_safe=0 position=0 is_global
    local account_home
    if [ -r /etc/passwd ]; then
        while IFS= read -r account_home; do
            account_home="${account_home%/}"
            umask_files+=("$account_home/.profile" "$account_home/.kshrc" "$account_home/.cshrc" "$account_home/.login" "$account_home/.bash_profile" "$account_home/.bashrc")
        done < <(ciip_account_list passwd /etc/passwd homes | awk -F: '!/^[#+-]/ && $6 ~ /^\// && $7 !~ /(nologin|false)$/ && $7 !~ /\/(sync|shutdown|halt)$/ && !seen[$6]++ { print $6 }' 2>/dev/null)
    fi
    local blocked=0
    local safe=0 weak=0 invalid=0 candidates value actual_file login_defaults unresolved=0

    for umask_file in "${umask_files[@]}"; do
        is_global=0
        (( position >= global_files )) || is_global=1
        position=$((position + 1))
        case "$umask_file" in /root/*) is_global=0 ;; esac
        for actual_file in $umask_file; do
            if unix_path_blocked "$actual_file"; then
                blocked=$((blocked + 1))
                continue
            fi
            [[ -f "$actual_file" || -L "$actual_file" ]] || continue
            config_files_checked=$((config_files_checked + 1))
            login_defaults=0
            [[ "$actual_file" == */default/login ]] && login_defaults=1
            if [[ ! -f "$actual_file" ]] ||
               ! candidates="$(if [[ "$actual_file" == */security/user ]]; then
                    command_exec awk '
                        /^[[:space:]]*([*#]|$)/ { next }
                        /^[^[:space:]=:]+:/ { stanza=$1; next }
                        /^[[:space:]]*umask([[:space:]=]|$)/ {
                            value=$0
                            valid=sub(/^[[:space:]]*umask[[:space:]]*=[[:space:]]*/, "", value)
                            sub(/[[:space:]]+$/, "", value)
                            if (!valid || value == "" || stanza == "") print "?"
                            else print value
                        }
                    ' "$actual_file"
                else
                    unix_umask_candidates "$actual_file" "$login_defaults"
                fi 2>/dev/null)"; then
                invalid=$((invalid + 1))
                continue
            fi
            # 전역 파일이 읽어 들이는 다른 파일에서 약한 값으로 바꾸거나 확인할 수 없으면 확정하지 않는다.
            if (( is_global && ! login_defaults )) && [[ "$actual_file" != */security/user ]]; then
                while IFS= read -r value; do
                    [[ -n "$value" ]] || continue
                    if [[ "$value" == !* ]]; then
                        unresolved=1
                        umask_details+=$'\n'"- ${value#!}"
                        continue
                    fi
                    if [[ "$value" == \?* ]]; then
                        umask_details+=$'\n'"- 따라가지 않은 다른 파일(판정 제외): ${value#\?}"
                        continue
                    fi
                    invalid=$((invalid + 1))
                    umask_details+=$'\n'"- 읽어 들이는 다른 파일: $value"
                done < <(unix_startup_includes "$actual_file" \
                    "(^|[^A-Za-z0-9_])umask[ \t]+([0-7]|[0-7]*([0145][0-7]|[0-7][0145])|[^0-7 \t;][^ \t;]*)([ \t;]|$)" \
                    "^[ \t]*umask[ \t]+[0-7]+" '/etc/profile.d/*.sh' "" 1 "$inspected_profiles")
                if [[ "$actual_file" == /etc/profile.d/*.sh && "$actual_file" != *$'\n'* ]]; then
                    inspected_profiles+="$actual_file"$'\n'
                fi
            fi
            [[ -n "$candidates" ]] || continue
            while IFS= read -r value; do
                if [[ ! "$value" =~ ^[0-7]{1,4}$ ]] || (( 8#$value > 0777 )); then
                    invalid=$((invalid + 1))
                elif (( (8#$value & 0022) == 0022 )); then
                    safe=$((safe + 1))
                    if (( is_global )) && { [[ "$actual_file" != */security/user ]] ||
                       command_exec awk '
                           /^[[:space:]]*([*#]|$)/ { next }
                           /^[^[:space:]=:]+:/ { stanza=$1; next }
                           stanza == "default:" && /^[[:space:]]*umask[[:space:]]*=/ { found=1 }
                           END { exit !found }
                       ' "$actual_file" 2>/dev/null; }; then
                        global_safe=$((global_safe + 1))
                    fi
                else
                    weak=$((weak + 1))
                    local display
                    ciip_display_name display "$actual_file"
                    umask_details+=$'\n'"- 미차단: $display (umask $value)"
                fi
            done <<< "$candidates"
        done
    done

    printf -v command_result -- '- 설정 파일: %s개\n- 그룹·기타 쓰기 차단: %s건\n- 미차단: %s건\n- 해석 불가: %s건\n- 접근 거부: %s건' "$config_files_checked" "$safe" "$weak" "$invalid" "$blocked"
    command_result+="$umask_details"
    if (( invalid == 0 && weak > 0 && safe == 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="확인한 UMASK 설정에서 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
    elif (( ! unresolved && invalid == 0 && blocked == 0 && safe > 0 && weak == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 UMASK 설정이 그룹과 기타 사용자의 쓰기 권한을 차단합니다."
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="설정 누락, 상충 또는 해석 불가로 실제 로그인 세션의 UMASK를 확인해야 합니다."
    fi
    # 사용자 파일만으로는 다른 계정의 적용값을 알 수 없으므로 전역 설정이 있어야 양호다.
    if [[ "$diagnosis_result" == GOOD ]] && (( global_safe == 0 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="전역 UMASK 설정이 확인되지 않아 계정별 로그인 세션의 적용값을 확인해야 합니다."
    fi
    # 가이드의 FTP UMASK 설정(vsFTP, ProFTP)도 판정에 넣는다.
    source "$SCRIPT_DIR/lib/ftp_umask.sh"
    apply_unix_ftp_umask /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf /etc/proftpd.conf /etc/proftpd/proftpd.conf
    ciip_account_gate --homes /etc/passwd passwd

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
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
