#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local available_mb=$(df -m . | tail -1 | awk '{print $4}')

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

escape_json_string() {
    LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
        }
        {
            if (NR > 1) printf "%s", "\\n"
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    ' <<< "$1"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "guideline": {
    "purpose": "${guideline_purpose}",
    "security_threat": "${guideline_threat}",
    "judgment_criteria_good": "${guideline_criteria_good}",
    "judgment_criteria_bad": "${guideline_criteria_bad}",
    "remediation": "${guideline_remediation}"
  },
  "timestamp": "$(result_timestamp)",
  "hostname": "${hostname}"
}
EOF
}

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    mkdir -p "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${TIMESTAMP}"
}

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}")

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" > "${result_path}.json" || return 1

    # JSON 유효성 검증 (jq가 있을 경우)
    if command -v jq &>/dev/null; then
        if ! jq empty "${result_path}.json" &>/dev/null; then
            echo "❌ 치명적 오류: JSON 유효성 검증 실패" >&2
            echo "파일: ${result_path}.json" >&2
            return 1
        fi
    fi

    echo "${result_path}.json"
}

save_text_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="${8:-}"
    local guideline_threat="${9:-}"
    local guideline_criteria_good="${10:-}"
    local guideline_criteria_bad="${11:-}"
    local guideline_remediation="${12:-}"

    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    # Appendix C 형식으로 텍스트 결과 생성 (PC run_all 표준 형식)
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    cat > "${result_path}.txt" << EOF || return 1
============================================================
[${item_id}] ${item_name}
============================================================
[${item_id}-START]

${inspection_summary}

[현황]
1) 진단 확인
command: ${command_executed}
command_result:
${command_result}

[${item_id}-END]

[${item_id}]Result : ${final_result}

[참고]
진단 목적: ${guideline_purpose}
보안 위협: ${guideline_threat}
양호 기준: ${guideline_criteria_good}
취약 기준: ${guideline_criteria_bad}
조치 방법: ${guideline_remediation}

============================================================
EOF

    echo "${result_path}.txt"
}

save_dual_result() {
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        save_json_result "$@"
        return $?
    fi

    # 개별 실행 모드: 파일로 저장 후 경로 출력
    local text_path
    save_json_result "$@" >/dev/null || return 1
    text_path=$(save_text_result "$@") || return 1

    #echo "JSON: ${json_path}"
    #echo "Text: ${text_path}"

    # 텍스트 파일 내용 출력 (사용자가 바로 확인 가능)
    echo ""
    #echo "============================================================"
    #echo "📄 상세 진단 결과"
    #echo "============================================================"
    cat "${text_path}"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}



ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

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
    # 1) PAM 복잡성 설정 확인 (pam_pwquality.so 또는 pam_cracklib.so)
    # 2) /etc/login.defs의 PASS_MAX_DAYS, PASS_MIN_DAYS 확인

    local is_secure=false
    local config_details=""
    local found_pam_module=false
    local complexity_ok=false
    local age_ok=false

    # Raw command outputs
    local pam_output=""
    local login_defs_output=""
    local newline=$'\n'

    # ============================================================================
    # 1) PAM 복잡성 설정 확인
    # ============================================================================
    local pam_files=("/etc/pam.d/common-password" "/etc/pam.d/passwd")
    local active_pam_file=""
    local module_pattern='^[[:space:]]*password[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_(pwquality|cracklib)\.so([[:space:]]|$)'

    for pam_file in "${pam_files[@]}"; do
        if pam_output="$(grep -E "$module_pattern" "$pam_file" 2>/dev/null)"; then
            found_pam_module=true
            active_pam_file="$pam_file"
            break
        fi
    done

    if [ "$found_pam_module" = true ]; then
        # 각 설정값 추출
        local minlen=$(echo "$pam_output" | grep -oP 'minlen=\K[0-9]+' | head -1)
        local ucredit=$(echo "$pam_output" | grep -oP 'ucredit=\K-?[0-9]+' | head -1)
        local lcredit=$(echo "$pam_output" | grep -oP 'lcredit=\K-?[0-9]+' | head -1)
        local dcredit=$(echo "$pam_output" | grep -oP 'dcredit=\K-?[0-9]+' | head -1)
        local ocredit=$(echo "$pam_output" | grep -oP 'ocredit=\K-?[0-9]+' | head -1)

        config_details="[PAM 복잡성] ${active_pam_file}: "
        config_details="${config_details}minlen=${minlen:-미설정}, "
        config_details="${config_details}ucredit=${ucredit:-미설정}, "
        config_details="${config_details}lcredit=${lcredit:-미설정}, "
        config_details="${config_details}dcredit=${dcredit:-미설정}, "
        config_details="${config_details}ocredit=${ocredit:-미설정}"

        # 판정: 모든 설정이 적절한지 확인
        # minlen >= 8, ucredit <= -1, lcredit <= -1, dcredit <= -1, ocredit <= -1
        local minlen_ok=false
        local ucredit_ok=false
        local lcredit_ok=false
        local dcredit_ok=false
        local ocredit_ok=false

        if [ -n "$minlen" ] && [ "$minlen" -ge 8 ]; then
            minlen_ok=true
        fi

        if [ -n "$ucredit" ] && [ "$ucredit" -le -1 ]; then
            ucredit_ok=true
        fi

        if [ -n "$lcredit" ] && [ "$lcredit" -le -1 ]; then
            lcredit_ok=true
        fi

        if [ -n "$dcredit" ] && [ "$dcredit" -le -1 ]; then
            dcredit_ok=true
        fi

        if [ -n "$ocredit" ] && [ "$ocredit" -le -1 ]; then
            ocredit_ok=true
        fi

        # 모든 조건 충족 시 양호
        if [ "$minlen_ok" = true ] && [ "$ucredit_ok" = true ] && \
           [ "$lcredit_ok" = true ] && [ "$dcredit_ok" = true ] && \
           [ "$ocredit_ok" = true ]; then
            complexity_ok=true
        fi
    else
        config_details="[PAM 복잡성] 모듈 미설치 (pam_pwquality.so 또는 pam_cracklib.so 없음)"
        # 원본 grep 출력 저장 (검사한 모든 파일의 결과)
        local all_pam_checks=""
        for check_file in "${pam_files[@]}"; do
            if [ -f "$check_file" ]; then
                local file_output=$(grep -E "pam_pwquality.so|pam_cracklib.so" "$check_file" 2>/dev/null || echo "")
                if [ -n "$file_output" ]; then
                    all_pam_checks="${all_pam_checks}[${check_file}]${newline}${file_output}${newline}${newline}"
                fi
            fi
        done
        if [ -z "$all_pam_checks" ]; then
            pam_output="검사한 모든 PAM 파일에서 pam_pwquality.so 또는 pam_cracklib.so 미발견"
        else
            pam_output="${all_pam_checks}"
        fi
    fi

    # ============================================================================
    # 2) 비밀번호 사용 기간 확인 (/etc/login.defs)
    # ============================================================================
    local login_defs_file="/etc/login.defs"
    local pass_max_days=""
    local pass_min_days=""

    if [ -f "$login_defs_file" ]; then
        # Raw output 저장
        login_defs_output=$(grep -E "^[\s]*(PASS_MAX_DAYS|PASS_MIN_DAYS)" "$login_defs_file" 2>/dev/null || echo "")

        pass_max_days=$(echo "$login_defs_output" | grep "PASS_MAX_DAYS" | awk '{print $2}')
        pass_min_days=$(echo "$login_defs_output" | grep "PASS_MIN_DAYS" | awk '{print $2}')

        config_details="${config_details} | [사용 기간] PASS_MAX_DAYS=${pass_max_days:-미설정}, PASS_MIN_DAYS=${pass_min_days:-미설정}"

        # 판정: PASS_MAX_DAYS <= 90, PASS_MIN_DAYS >= 1
        local max_days_ok=false
        local min_days_ok=false

        if [[ "$pass_max_days" =~ ^[0-9]+$ ]] && [ "$pass_max_days" -ge 1 ] && [ "$pass_max_days" -le 90 ]; then
            max_days_ok=true
        fi

        if [[ "$pass_min_days" =~ ^[0-9]+$ ]] && [ "$pass_min_days" -ge 1 ]; then
            min_days_ok=true
        fi

        if [ "$max_days_ok" = true ] && [ "$min_days_ok" = true ]; then
            age_ok=true
        fi
    else
        config_details="${config_details} | [사용 기간] /etc/login.defs 파일 없음"
        # 원본 ls -l 출력 저장 (파일 존재 여부 확인)
        login_defs_output=$(ls -l "$login_defs_file" 2>/dev/null || echo "파일 없음: ${login_defs_file}")
    fi

    local account_age_unknown=true account_age_counts=""
    if [[ -r /etc/passwd && -r /etc/shadow ]] &&
       account_age_counts="$(awk -F: '
           FNR == NR { shell[$1] = $7; next }
           ($1 in shell) && shell[$1] !~ /(^|\/)(false|nologin)$/ &&
               $2 != "" && $2 !~ /^[!*]/ {
               checked++
               if ($4 !~ /^[0-9]+$/ || $5 !~ /^[0-9]+$/ ||
                   $4 < 1 || $5 > 90 || $5 < $4) bad++
           }
           END { printf "%d:%d", checked, bad }
       ' /etc/passwd /etc/shadow 2>/dev/null)" &&
       [[ "$account_age_counts" =~ ^([0-9]+):([0-9]+)$ ]]; then
        account_age_unknown=false
        config_details+=" | [기존 로컬 계정] 확인 ${BASH_REMATCH[1]}개, 기간 기준 미충족 ${BASH_REMATCH[2]}개"
        if [[ "${BASH_REMATCH[2]}" != 0 ]]; then
            age_ok=false
        fi
    fi

    # ============================================================================
    # 최종 판정
    # ============================================================================
    # 복잡성 설정과 사용 기간 설정 모두 확인되어야 양호
    if [ "$complexity_ok" = true ] && [ "$age_ok" = true ]; then
        is_secure=true
    fi

    if [ "$found_pam_module" = false ]; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 복잡성 정책 미설정 (PAM 모듈 없음)"
    elif [[ "$is_secure" == true && "$account_age_unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="기존 로컬 계정의 비밀번호 사용 기간을 조회할 수 없습니다 (${config_details})"
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책 적절하게 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 관리 정책 부적절하게 설정됨 (${config_details})"
    fi

    # 명령어 실행 결과 결합 (raw output)
    command_result="[PAM Password File: ${active_pam_file:-[none]}]${newline}${pam_output}${newline}${newline}"
    command_result="${command_result}[/etc/login.defs]${newline}${login_defs_output}"

    command_executed="grep -E 'pam_pwquality.so|pam_cracklib.so' /etc/pam.d/common-password /etc/pam.d/passwd; grep -E '^PASS_(MAX|MIN)_DAYS' /etc/login.defs"

    #echo ""
    #echo "진단 결과: ${status}"
    #echo "판정: ${diagnosis_result}"
    #echo "설명: ${inspection_summary}"
    #echo ""

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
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
