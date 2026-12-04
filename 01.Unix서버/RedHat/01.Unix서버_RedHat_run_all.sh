#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-17
# ============================================================================
# [점검 항목 상세]
# @ID          : All
# @Category    : Unix Server (유닉스 서버)
# @Platform    : RedHat Enterprise Linux
# @Severity    : 중
# @Title       : 모든 Unix 서버 점검 스크립트 실행
# @Description : Unix 서버 모든 점검 항목을 실행하는 스크립트 (Unix 형식)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

echo ""
echo "=============================================================================="
echo "KISA-CIIP-2026 Vulnerability Assessment Scripts"
echo "Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved."
echo "Version: 1.0.0"
echo "Last Updated: 2026-01-17"
echo "=============================================================================="
echo ""

# 스크립트 디렉토리 설정
RUNNER_SESSION_PATH="${PATH-}"
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

set -euo pipefail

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

init_runall_text_file() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"

    local hostname=$(get_hostname)
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/results/${date_suffix}"

    # 결과 디렉토리 생성
    mkdir -p "${result_dir}"

    # 텍스트 파일 경로 설정 (전역 변수)
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    TXT_FILE="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.txt"

    # 헤더 생성
    cat > "${TXT_FILE}" << EOF
==============================================================================
KISA-CIIP-2026 Vulnerability Assessment Scripts
Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
Version: 1.0.0
Last Updated: 2026-01-16
==============================================================================

=================================================================
KISA 취약점 진단 시스템 - 전체 항목 진단 결과
=================================================================

카테고리: ${category}
플랫폼: ${platform}
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
호스트네임: ${hostname}

-----------------------------------------------------------------
진단 통계
-----------------------------------------------------------------
EOF

    # TXT_FILE 전역 변수 설정 (호출자에게 반환)
    printf '%s' "${TXT_FILE}"
}

append_runall_text_result() {
    local json_obj="$1"
    local txt_file="$2"

    # JSON 필드 추출
    local item_id=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""
    local item_name=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_name":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    # inspection 객체에서 추출
    local summary=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"summary":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    local command=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"command":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""
    local command_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"command_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
    # \r\n 이스케이프 문자를 실제 줄바꿈으로 변환
    command_result=$(echo "$command_result" | sed 's/\\r\\n/\n/g; s/\\n/\n/g; s/\\r/\r/g')
    local final_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1) || echo ""

    # guideline 객체에서 추출 (단순화된 패턴)
    local guideline_purpose=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"purpose":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_threat=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"security_threat":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_criteria_good=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"judgment_criteria_good":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_criteria_bad=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"judgment_criteria_bad":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")
    local guideline_remediation=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"remediation":[[:space:]]*"([^"]*)".*/\1/p' | tail -1 || echo "")

    # TXT 형식으로 append (PC run_all과 동일한 형식)
    cat >> "${txt_file}" << EOF

============================================================
[${item_id}]${item_name}
============================================================
[${item_id}-START]

${summary}

[현황]
1) 진단 확인
command: ${command}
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
}

create_runall_aggregated_results() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"
    local total_items="$4"
    shift 4

    local failed_ids=()
    if [[ "${1:-}" == "--failed-items" ]]; then
        shift
        while (( $# )) && [[ "$1" != "--" ]]; do
            [[ "$1" =~ ^U-[0-9]{2}$ ]] || return 1
            failed_ids+=("$1")
            shift
        done
        [[ "${1:-}" == "--" ]] || return 1
        shift
    fi

    local results_json_array=()

    # 실제로는 RESULTS_JSON의 각 항목에서 final_result를 확인하여 분류
    local good_items_array=()  # 양호 (GOOD)
    local vuln_items_array=()  # 취약 (VULNERABLE)
    local manual_items_array=() # 수동진단 (MANUAL)
    local na_items_array=()
    local error_items_array=()

    for json_obj in "$@"; do
        # JSON 파싱
        local item_id=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
        local final_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")

        results_json_array+=("$json_obj")

        # final_result에 따라 분류
        case "$final_result" in
            "GOOD")
                good_items_array+=("$item_id")
                ;;
            "VULNERABLE")
                vuln_items_array+=("$item_id")
                ;;
            "MANUAL")
                manual_items_array+=("$item_id")
                ;;
            "N/A")
                na_items_array+=("$item_id")
                ;;
            *)
                error_items_array+=("$item_id")
                ;;
        esac
    done

    local good_count=${#good_items_array[@]}
    local vuln_count=${#vuln_items_array[@]}
    local manual_count=${#manual_items_array[@]}
    local na_count=${#na_items_array[@]}
    local error_count=${#error_items_array[@]}
    local total_count=$((good_count + vuln_count + manual_count + na_count + error_count))
    if (( total_count < total_items )); then
        error_count=$((error_count + total_items - total_count))
    fi

    local hostname=$(get_hostname)
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/results/${date_suffix}"

    # 결과 디렉토리 생성
    mkdir -p "${result_dir}"

    # 통계를 텍스트 파일에 append
    if [ -n "${TXT_FILE:-}" ] && [ -f "${TXT_FILE}" ]; then
        local good_rate=0
        if [ "$total_items" -gt 0 ]; then
            good_rate=$(awk "BEGIN {printf \"%.1f\", ($good_count * 100.0) / $total_items}")
        fi

        # Bash before 4.4 treats direct expansion of empty arrays as unset under nounset.
        cat >> "${TXT_FILE}" << EOF

총 항목: ${total_items}
양호: ${good_count}
취약: ${vuln_count}
N/A: ${na_count}
진단 실패: ${error_count}
수동: ${manual_count}
양호율: ${good_rate}%

-----------------------------------------------------------------
양호 항목 (${good_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${good_items_array[@]+"${good_items_array[@]}"})

-----------------------------------------------------------------
취약 항목 (${vuln_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${vuln_items_array[@]+"${vuln_items_array[@]}"})

-----------------------------------------------------------------
수동 진단 항목 (${manual_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${manual_items_array[@]+"${manual_items_array[@]}"})

-----------------------------------------------------------------
해당 없음 항목 (${na_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${na_items_array[@]+"${na_items_array[@]}"})

-----------------------------------------------------------------
진단 실패 항목 (${error_count}개)
-----------------------------------------------------------------
$(printf '%s\n' ${error_items_array[@]+"${error_items_array[@]}"})

EOF
        # 텍스트 파일에 푸터 추가
        cat >> "${TXT_FILE}" << EOF

=================================================================
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
=================================================================
EOF
        echo "📄 통합 텍스트 결과 완료: ${TXT_FILE}"
    fi

    # JSON 통합 결과 생성
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    local json_file="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.json"

    # 최종 JSON 생성
    (
        echo "{"
        echo "  \"category\": \"${category}\","
        echo "  \"platform\": \"${platform}\","
        echo '  "runtime": "sh",'
        echo "  \"total_items\": ${total_items},"
        echo "  \"good_items\": ${good_count},"
        echo "  \"vulnerable_items\": ${vuln_count},"
        echo "  \"manual_items\": ${manual_count},"
        echo "  \"not_applicable_items\": ${na_count},"
        echo "  \"error_items\": ${error_count},"
        echo "  \"timestamp\": \"$(result_timestamp)\","
        echo "  \"hostname\": \"${hostname}\","
        if (( ${#failed_ids[@]} )); then
            echo '  "execution_errors": ['
            local index
            for ((index=0; index<${#failed_ids[@]}; index++)); do
                (( index == 0 )) || printf ',\n'
                printf '    {"item_id":"%s","reason":"check failed or returned no valid result"}' "${failed_ids[index]}"
            done
            printf '\n  ],\n'
        fi
        echo "  \"items\": ["
        local first=true
        for json_obj in ${results_json_array[@]+"${results_json_array[@]}"}; do
            if [ "$first" = true ]; then
                first=false
            else
                echo ","
            fi
            printf '%s\n' "$json_obj" | sed 's/^/    /'
        done
        echo ""
        echo "  ]"
        echo "}"
    ) > "${json_file}"

    echo "📊 통합 JSON 결과 저장: ${json_file}"
}

# 통합 결과 파일 생성 set -u 대응 코드 삽입
declare -a RESULTS_JSON=()

# ============================================================================
# 전체 진단 설정
# ============================================================================
CATEGORY="Unix 서버"
PLATFORM="RedHat"
TOTAL_ITEMS=67  # U-01~U-67

# 결과 저장 배열
declare -a RESULTS_JSON=()
declare -a FAILED_ITEMS=()
declare -a PASSED_ITEMS=()

# 진단 항목 목록 (U-01~U-67)
DIAGNOSIS_ITEMS=()
for i in {1..67}; do
    DIAGNOSIS_ITEMS+=("$(printf 'U-%02d' $i)")
done

# ============================================================================
# 진단 실행 함수 (Unix run_all 패턴)
# ============================================================================

# 단일 항목 진단 실행
run_single_check() {
    local item_id="$1"
    shift
    local script_file="${SCRIPT_DIR}/${item_id//-/}_check.sh"
    local tmp_output=$(mktemp)

    # 스크립트 파일 존재 확인
    if [ ! -f "$script_file" ]; then
        echo "[WARN] 스크립트 파일 없음: ${script_file}" >&2
        FAILED_ITEMS+=("$item_id")
        rm -f "$tmp_output"
        return 1
    fi

    # 진단 스크립트 실행 (출력 캡처)
    local start_time=$(date +%s)
    local exit_code=0

    # run_all 모드 설정 후 스크립트 실행
    export UNIX_RUNALL_MODE=1
    if [[ "$item_id" == "U-14" ]]; then
        CIIP_U14_SESSION_PATH="$RUNNER_SESSION_PATH" bash "$script_file" > "$tmp_output" 2>&1 || exit_code=$?
    elif [[ "$item_id" == "U-25" ]]; then
        bash "$script_file" "$@" > "$tmp_output" 2>&1 || exit_code=$?
    else
        bash "$script_file" > "$tmp_output" 2>&1 || exit_code=$?
    fi
    unset UNIX_RUNALL_MODE

    local end_time=$(date +%s)
    local duration=$((end_time - start_time))

    # 결과 JSON 파싱 (stdout 캡처에서 추출)
    local json_output=""
    local final_result=""
    local summary=""
    local item_name=""

    # tmp_output에서 JSON 추출 (완전한 JSON 객체)
    json_output=$(awk '
    BEGIN { obj=0; brace=0; in_json=0 }
    /^{/ {
        if (brace == 0) {
            obj = 1
            in_json = 1
        }
        brace++
    }
    /^}/ {
        brace--
        if (brace == 0 && obj) {
            print
            exit
        }
    }
    in_json { print }
    ' "$tmp_output")

    if [ "$exit_code" -eq 0 ]; then
        local reported_id
        reported_id=$(printf '%s\n' "$json_output" | sed -n 's/^[[:space:]]*"item_id":[[:space:]]*"\([^"]*\)".*/\1/p')
        item_name=$(printf '%s\n' "$json_output" | sed -n 's/^[[:space:]]*"item_name":[[:space:]]*"\([^"]*\)".*/\1/p')
        final_result=$(printf '%s\n' "$json_output" | sed -n 's/^[[:space:]]*"final_result":[[:space:]]*"\([^"]*\)".*/\1/p')
        summary=$(printf '%s\n' "$json_output" | sed -n 's/^[[:space:]]*"summary":[[:space:]]*"\([^"]*\)".*/\1/p')
        case "$final_result" in
            GOOD|VULNERABLE|MANUAL|N/A) ;;
            *) exit_code=1 ;;
        esac
        if [[ "$reported_id" != "$item_id" ]]; then
            exit_code=1
        fi
    fi

    if [ "$exit_code" -eq 0 ]; then
        RESULTS_JSON+=("$json_output")
        PASSED_ITEMS+=("$item_id")
    else
        FAILED_ITEMS+=("$item_id")
        final_result="ERROR"
        summary="진단 스크립트가 올바른 결과를 반환하지 않았습니다."
        json_output=""
    fi

    # 진단 결과 요약
    echo "==================================================================="
    echo "진단 항목: ${item_id} (${current}/${TOTAL_ITEMS})"
    echo "==================================================================="
    echo "진단 항목: ${item_id} - ${item_name}"
    echo "${summary}"
    echo "  > 진단 완료: ${final_result}"
    echo ""

    # 텍스트 파일에 결과 append
    if [ -n "${json_output}" ] && [ -n "${TXT_FILE:-}" ]; then
        append_runall_text_result "$json_output" "$TXT_FILE"
    fi

    # 임시 파일 삭제
    rm -f "$tmp_output"

    return "$exit_code"
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    local -a u25_roots=()
    if [[ "${1-}" == "--u25-roots" ]]; then
        shift
        if (( $# == 0 )); then
            echo "Usage: $0 --u25-roots /absolute/mount [more mounts...]" >&2
            return 2
        fi
        u25_roots=(/ "$@")
    fi

    echo "==================================================================="
    echo "KISA 취약점 진단 시스템 - 전체 항목 일괄 진단"
    echo "==================================================================="
    echo "카테고리: ${CATEGORY}"
    echo "플랫폼: ${PLATFORM}"
    echo "진단 항목: ${DIAGNOSIS_ITEMS[*]}"
    echo "==================================================================="
    echo ""

    # 디스크 공간 확인
    check_disk_space

    # 텍스트 파일 초기화
    TXT_FILE=$(init_runall_text_file "${CATEGORY}" "${PLATFORM}" "${SCRIPT_DIR}")

    # 진단 시작 시간
    local start_time=$(date +%s)

    # 각 항목 진단 실행
    local current=0
    for item_id in "${DIAGNOSIS_ITEMS[@]}"; do
        current=$((current + 1))

        if ! run_single_check "$item_id" "${u25_roots[@]}"; then
            echo "[WARN] ${item_id} 진단 실패" >&2
        fi
    done

    # 진단 종료 시간
    local end_time=$(date +%s)
    local total_duration=$((end_time - start_time))

    echo ""
    echo "==================================================================="
    echo "전체 진단 완료"
    echo "==================================================================="
    echo "총 소요 시간: ${total_duration}초 ($((total_duration / 60))분)"
    echo "성공: ${#PASSED_ITEMS[@]}개"
    echo "실패: ${#FAILED_ITEMS[@]}개"
    echo "==================================================================="
    echo ""

    # 통합 결과 파일 생성
    create_runall_aggregated_results \
        "${CATEGORY}" \
        "${PLATFORM}" \
        "${SCRIPT_DIR}" \
        "${TOTAL_ITEMS}" \
        --failed-items "${FAILED_ITEMS[@]}" -- \
        "${RESULTS_JSON[@]}"

    echo ""
    echo "[완료] 전체 진단 완료"
    echo ""

    (( ${#FAILED_ITEMS[@]} == 0 ))
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
