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
source "${SCRIPT_DIR}/lib/linux_session_timeout.sh"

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
    local reviewed_homes=$'\n' proftpd_seen=$'\n'
    local account display location index row weak_list="" invalid_list=""
    local -a weak_at=()
    local proftpd_start include profile_line="" profile_weak=false ftp_invalid=0 ftp_weak=0
    local -a home_files=()
    if [[ ( -e /etc/profile.d || -L /etc/profile.d ) &&
          ( ! -d /etc/profile.d || ! -r /etc/profile.d || ! -x /etc/profile.d ) ]]; then
        invalid=$((invalid + 1))
        invalid_list+=$'\n  - /etc/profile.d (목록 확인 불가)'
    fi
    for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/profile.d/sh.local /etc/csh.cshrc /etc/csh.login /etc/login.defs /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf; do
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
            [[ "$reviewed_homes" != *$'\n'"$home"$'\n'* ]] || continue
            reviewed_homes+="$home"$'\n'
            for file in "$home"/.bash_profile "$home"/.bash_login "$home"/.profile "$home"/.bashrc "$home"/.kshrc "$home"/.cshrc "$home"/.login; do
                [[ -f "$file" ]] && files+=("$file") && home_files+=("$file")
            done
        done < <(ciip_account_list passwd /etc/passwd homes)
    else
        invalid=$((invalid + 1))
        invalid_list+=$'\n  - /etc/passwd (읽기 불가)'
    fi

    # ProFTPD는 Include로 읽는 파일의 Umask도 적용한다. 목록 끝에 붙여 다른 설정과 구분한다.
    # 확인하지 못한 ProFTPD 설정은 따로 세어 양호만 막고, 다른 설정으로 확인한 취약은 바꾸지 않는다.
    proftpd_start=${#files[@]}
    for file in /etc/proftpd.conf /etc/proftpd/proftpd.conf; do
        [[ -f "$file" ]] && files+=("$file")
    done
    for ((index=proftpd_start; index<${#files[@]}; index++)); do
        if [[ ! -r "${files[index]}" ]]; then
            ftp_invalid=$((ftp_invalid + 1))
            ciip_display_name display "${files[index]}"
            invalid_list+=$'\n'"  - $display (읽기 불가)"
            unset 'files[index]'
            files=(${files[@]+"${files[@]}"})
            index=$((index - 1))
            continue
        fi
        proftpd_seen+="${files[index]}"$'\n'
        while IFS= read -r include; do
            [[ "$include" != */ ]] || include+='*'
            [[ ! -d "$include" ]] || include+='/*'
            row=${include%/*}
            if [[ "$include" != /* || "$row" == *[*?[]* || ! -r "$row" || ! -x "$row" ||
                  ( "$include" != *[*?[]* && ! -f "$include" ) ]]; then
                ftp_invalid=$((ftp_invalid + 1))
                ciip_display_name display "${files[index]}"
                invalid_list+=$'\n'"  - $display (Include 대상 확인 불가)"
                continue
            fi
            while IFS= read -r -d '' file; do
                [[ ! -f "$file" || "$proftpd_seen" == *$'\n'"$file"$'\n'* ]] || files+=("$file")
                proftpd_seen+="$file"$'\n'
            done < <(shopt -s nullglob; IFS=; for file in $include; do printf '%s\0' "$file"; done)
        done < <(command_exec awk '{ sub(/#.*/, "") } tolower($1) == "include" { sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, ""); sub(/[[:space:]]+$/, ""); gsub(/"/, ""); print }' "${files[index]}" 2>/dev/null)
    done

    # 파일명에 개행이 있어도 한 설정이 한 행이 되도록 인자 번호로 위치를 전달한다.
    if (( ${#files[@]} )) &&
       output="$(command_exec awk -v proftpd="$proftpd_start" '
            BEGIN { for (i=1; i<ARGC; i++) pos[ARGV[i]]=i-1 }
            function emit(v) { print pos[FILENAME] ":" FNR ":" v }
            { sub(/#.*/, "") }
            # ProFTPD의 Umask는 파일용과 폴더용 값 두 개를 받는다. 안전한 값은 세지 않고, 조건 블록 안의 값은 적용 여부를 알 수 없다.
            pos[FILENAME] >= proftpd {
                if (FNR == 1) optional=0
                if (tolower($1) ~ /^<if/) optional++
                else if (tolower($1) ~ /^<\/if/) optional--
                if (tolower($1) != "umask") next
                for (i=2; i<=NF || i==2; i++)
                    if ($i !~ /^[0-7]?[0-7]?[2367][2367]$/) { emit(optional || NF > 3 ? "unknown" : ($i == "" ? "unknown" : $i)); break }
                next
            }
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
            if [[ "${files[index]}" == /etc/profile ]]; then
                profile_line=${row%%:*} profile_weak=false
                [[ ! "$value" =~ ^[0-7]{1,4}$ ]] || (( (8#$value & 0022) == 0022 )) || profile_weak=true
            fi
            if [[ ! "$value" =~ ^[0-7]{1,4}$ ]] || (( 8#$value > 0777 )); then
                if (( index < proftpd_start )); then invalid=$((invalid + 1)); else ftp_invalid=$((ftp_invalid + 1)); fi
                invalid_list+=$'\n'"  - $location (UMASK 해석 불가)"
            elif (( (8#$value & 0022) == 0022 )); then
                safe=$((safe + 1))
            else
                weak=$((weak + 1))
                (( index < proftpd_start )) || ftp_weak=$((ftp_weak + 1))
                weak_at+=("$index ${row%%:*}")
                weak_list+=$'\n'"  - $location (UMASK $value)"
            fi
        done <<< "$output"
        context="$(command_exec umask)"
        command_result="- 진단 프로세스 UMASK: $context"$'\n'"- 그룹·기타 쓰기 차단: ${safe}건"
        command_result+=$'\n'"- 그룹·기타 쓰기 미차단: ${weak}건$weak_list"
        command_result+=$'\n'"- 해석 또는 접근 불가: $((invalid + ftp_invalid))건$invalid_list"
        if (( invalid == 0 && safe == 0 && (weak > ftp_weak || (weak > 0 && ftp_invalid == 0)) )); then
            # 조건문이나 함수 안에만 있는 값은 적용 여부를 알 수 없다. 셸 파일이 아닌 설정의 값은 그대로 적용된다.
            for row in "${weak_at[@]}"; do
                file=${files[${row%% *}]}
                case "$file" in
                    /etc/profile|*.sh|*/sh.local|*bashrc|*/.bash_*|*/.profile|*/.kshrc)
                        linux_tmout_standalone "$file" "${row#* }" || continue ;;
                esac
                diagnosis_result="VULNERABLE"
                status="취약"
                break
            done
            if [[ "$diagnosis_result" == VULNERABLE ]]; then
                inspection_summary="확인한 UMASK 설정에서 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
            else
                inspection_summary="그룹이나 기타 사용자의 쓰기를 막지 않는 UMASK가 조건문이나 함수 안에만 있습니다. 로그인 세션의 적용값을 확인하세요."
            fi
        elif (( invalid == 0 )) && [[ "$profile_weak" == true ]] &&
             linux_profile_umask_final /etc/profile "$profile_line" /etc/profile.d ${home_files[@]+"${home_files[@]}"}; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="로그인할 때 마지막에 적용되는 /etc/profile의 UMASK가 그룹 또는 기타 사용자의 쓰기 권한을 차단하지 않습니다."
        elif (( invalid == 0 && ftp_invalid == 0 && safe > 0 && weak == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="확인한 UMASK 설정이 그룹과 기타 사용자의 쓰기 권한을 차단합니다."
        fi
    fi

    # 사용자 파일만으로는 다른 계정의 적용값을 알 수 없으므로 전역 설정이 있어야 양호다.
    # 일반 사용자가 읽지 못하는 파일의 값은 일반 사용자의 세션에 적용되지 않는다.
    local startup_mode hidden_list=""
    local -a reference_umask_files=(${files[@]+"${files[@]}"})
    local -a global_files=()
    if [[ "$diagnosis_result" == GOOD ]]; then
        while IFS= read -r -d '' file; do
            if linux_startup_hidden "$file"; then
                ciip_display_name display "$file"
                hidden_list+=$'\n'"  - $display (권한 $startup_mode)"
            else
                global_files+=("$file")
            fi
        done < <(command_exec grep -ElZ '^[[:space:]]*umask[[:space:]]' /etc/profile /etc/profile.d/*.sh /etc/profile.d/sh.local 2>/dev/null)
    fi
    # 전역 파일이 읽어 들이는 다른 파일에서 umask를 바꿀 수 있다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local sourced_list="" kind line
        files=()
        for file in /etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh /etc/profile.d/sh.local; do
            [[ ! -f "$file" || ! -r "$file" ]] || files+=("$file")
        done
        while IFS=' ' read -r index line kind value; do
            [[ -n "$value" ]] || continue
            if [[ "$kind" == error ]]; then sourced_list+=" 판독 규칙 확인 불가"; break; fi
            # 읽어 들인 뒤 같은 파일에서 조건 없이 다시 정한 안전한 값은 바뀌지 않는다.
            row=$(command_exec awk -v at="$line" '
                FNR >= at && /(^|[;&|()[:space:]])(exit|return|exec)([;&|()[:space:]]|$)/ { exit }
                FNR > at && !held && /^[[:space:]]*umask[[:space:]]+[0-7]+[[:space:]]*(#.*)?$/ { last=FNR }
                { held=/\\$/ }
                END { print last }' "${files[index-1]}" 2>/dev/null) || row=""
            [[ "$kind" == fixed || -z "$row" ]] || ! linux_tmout_standalone "${files[index-1]}" "$row" || continue
            ciip_display_name location "${files[index-1]}:$line"
            ciip_display_name value "$value"
            if [[ "$kind" == blind ]]; then value="읽는 파일 확인 필요: $value"
            elif [[ "$kind" == unread ]]; then value+=" 조회 실패"
            else value+="의 umask 확인 필요"; fi
            sourced_list+=$'\n'"  - $location ($value)"
        done < <((( ! ${#files[@]} )) || linux_sourced_files umask "${files[@]}")
        if [[ -n "$sourced_list" ]]; then
            command_result+=$'\n'"- 전역 파일이 읽어 들이는 다른 파일:$sourced_list"
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="전역 시작 파일이 읽어 들이는 다른 파일에서 UMASK를 바꿀 수 있습니다. 로그인 세션의 적용값을 확인하세요."
        fi
    fi
    [[ -z "$hidden_list" ]] || command_result+=$'\n'"- 일반 사용자가 읽을 수 없는 전역 UMASK 파일:$hidden_list"
    if [[ "$diagnosis_result" == GOOD ]] && (( ! ${#global_files[@]} )) &&
       ! command_exec grep -Eq '^[[:space:]]*UMASK[[:space:]]' /etc/login.defs 2>/dev/null; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="전역 UMASK 설정이 확인되지 않아 계정별 로그인 세션의 적용값을 확인해야 합니다."
    fi
    # 전역 시작 파일에서 조건 없이 UMASK를 정하지 않으면 PAM이 정한 값이 로그인 세션에 남을 수 있다.
    local usergroups_list="" fixed=false
    while IFS= read -r file; do
        [[ -n "$file" ]] || continue
        ciip_display_name display "$file"
        usergroups_list+=$'\n'"  - $display"
    done < <(linux_umask_usergroups RedHat /etc/login.defs /etc/os-release /etc/passwd /etc/pam.d/common-session /etc/pam.d/postlogin \
        /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/login /etc/pam.d/sshd /etc/pam.d/su /etc/pam.d/su-l)
    command_result+=$'\n'"- 그룹·기타 쓰기를 허용할 수 있는 PAM 설정(pam_umask): ${usergroups_list:-없음}"
    if [[ "$diagnosis_result" == GOOD && -n "$usergroups_list" ]]; then
        for file in ${global_files[@]+"${global_files[@]}"}; do
            while IFS=: read -r row _; do
                [[ -z "$row" ]] || ! linux_tmout_standalone "$file" "$row" || fixed=true
            done < <(command_exec grep -nE '^[[:space:]]*umask[[:space:]]' "$file" 2>/dev/null)
        done
        if [[ "$fixed" == false ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="PAM의 pam_umask 설정 때문에 로그인할 때 그룹이나 기타 사용자의 쓰기를 막지 않는 UMASK가 적용될 수 있습니다. 적용값을 확인하고 필요하면 /etc/profile에 umask 022를 설정하세요."
        fi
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
