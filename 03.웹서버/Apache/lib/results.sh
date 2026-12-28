#!/bin/bash
# 점검 결과의 JSON·텍스트 출력과 전수 실행 집계

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/evidence.sh" || return 1

LAST_SAVED_ITEM_ID=""
LAST_SAVED_VERDICT=""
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
    local listing available_mb
    if ! listing=$(LC_ALL=C df -Pk "${SCRIPT_DIR:-.}" 2>/dev/null) ||
       ! available_mb=$(printf '%s\n' "$listing" | LC_ALL=C awk '
           END {
               if (NR < 2 || $4 !~ /^[0-9]+$/) exit 1
               printf "%.0f", int($4 / 1024)
           }
       '); then
        echo "디스크 가용 공간을 확인할 수 없어 점검을 계속합니다." >&2
        return 0
    fi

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

# Each report gets a random suffix even when several checks finish in the same second.
new_inspection_id() {
    local token
    token=$(LC_ALL=C od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]')
    [[ "$token" =~ ^[0-9a-f]{32}$ ]] || return 1
    printf '%s_%s' "$TIMESTAMP" "$token"
}

# Read the pretty-printed local report format. Skip incomplete files and unrelated items.
previous_inspection() {
    local hostname="$1" item="$2" root="$3" path
    local -a files=()
    for path in "$root"/*/"${hostname}_${item}_result_"*.json \
                "$root"/*/"${hostname}_"*_all_results_*.json; do
        [[ -f "$path" && ! -L "$path" ]] && files+=("$path")
    done
    # Older vendor web runners kept named item records in the platform-wide directory.
    if [[ -n "${CIIP_REPORT_INSTANCE:-}" && "$root" == */results/instances/"$CIIP_REPORT_INSTANCE" ]]; then
        for path in "${root%/instances/*}"/*/"${hostname}_WS_"*_all_results_*.json; do
            [[ -f "$path" && ! -L "$path" ]] && files+=("$path")
        done
    fi
    (( ${#files[@]} )) || return 0
    LC_ALL=C awk -v target="$hostname" -v control="$item" -v instance="${CIIP_REPORT_INSTANCE:-}" '
        function field(line) {
            sub(/^ *"[^"]+": "/, "", line)
            sub(/",?$/, "", line)
            return line
        }
        function choose() {
            if (name != control || host != target || reported_instance != instance) return
            if (!id) id = "legacy-" stem "-" control
            if (seq > file_seq || (seq == file_seq && id > file_id)) {
                file_seq = seq; file_id = id
            }
        }
        function finish() {
            if ((!legacy && last != "}") || (legacy && last !~ /^"execution_errors":\[.*\]\}$/) || !file_id) return
            if (file_seq > best_seq || (file_seq == best_seq && stamp > best_stamp) ||
                (file_seq == best_seq && stamp == best_stamp && file_id > best_id)) {
                best_seq = file_seq; best_id = file_id; best_stamp = stamp
            }
        }
        FNR == 1 {
            if (NR > 1) finish()
            stem = FILENAME; sub(/^.*\//, "", stem); sub(/\.json$/, "", stem)
            stamp = stem; sub(/^.*_(result|all_results)_/, "", stamp)
            file_seq = -1; file_id = ""; last = ""; batch = 0; legacy = 0
            vendor_archive = (instance != "" && $0 ~ /^\{"category":"WS","platform":"(JEUS|WebtoB)",/)
        }
        vendor_archive && /^"timestamp":".*","hostname":".*","items":\[$/ { legacy = 1; batch = 1 }
        /^\}$/ && legacy { choose() }
        /^  "items": \[$/ { batch = 1 }
        /^\{$|^    \{$/ { id = ""; host = ""; name = ""; reported_instance = ""; seq = 0 }
        /^  "item_id": "|^      "item_id": "/ { name = field($0) }
        /^  "instance": "|^      "instance": "/ { reported_instance = field($0) }
        /^  "hostname": "|^      "hostname": "/ { host = field($0) }
        /^  "inspection_id": "|^      "inspection_id": "/ { id = field($0) }
        /^  "inspection_sequence": |^      "inspection_sequence": / {
            value = $0; sub(/^.*: /, "", value); seq = value + 0
        }
        /^\}$/ && !batch { choose() }
        /^    \},?$/ && batch { choose() }
        NF { last = $0 }
        END { finish(); if (best_id) printf "%d\t%s\n", best_seq, best_id }
    ' "${files[@]}"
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

    local inspection_id="${inspection_id:-}" inspection_sequence="${inspection_sequence:-1}" previous_json="${previous_json:-null}"
    if [[ -z "$inspection_id" ]]; then
        inspection_id=$(new_inspection_id) || return 1
    fi
    local field
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        printf -v "$field" '%s' "$(escape_json_string "${!field}")"
    done

    local hostname instance_json=""
    if [[ -n "${CIIP_REPORT_INSTANCE:-}" ]]; then
        printf -v instance_json '\n  "instance": "%s",' "$(escape_json_string "$CIIP_REPORT_INSTANCE")"
    fi
    hostname=$(escape_json_string "$(get_hostname)")

    cat << EOF
{
  "item_id": "${item_id}",
  "item_name": "${item_name}",${instance_json}
  "inspection_id": "${inspection_id}",
  "inspection_sequence": ${inspection_sequence},
  "previous_inspection_id": ${previous_json},
  "inspection": {
    "summary": "${inspection_summary}",
    "status": "${status}"
  },
  "final_result": "${final_result}",
  "command": "${command_executed}",
  "command_result": "${command_result}",
  "operator_statement": "$(escape_json_string "${CIIP_STATEMENT:-}")",${statement_status_json:-}${service_state_json:-}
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

# 새 보고서와 디렉터리만 소유자 전용으로 만들고 호출자의 umask는 유지한다.
make_report_directory() (
    umask go-rwx
    mkdir -p "$1"
)

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    make_report_directory "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${LAST_INSPECTION_ID:-$TIMESTAMP}"
}

# Only clean up a file after this process has opened it without overwriting a prior report.
ciip_write_new_report() (
    umask go-rwx
    set -C
    exec > "$1" || exit 1
    if ! cat; then
        rm -- "$1"
        exit 1
    fi
)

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
    local json_content
    json_content=$(generate_json_content \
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
        "${guideline_remediation}") || return 1

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content"
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    ciip_write_new_report "${result_path}.json" <<< "$json_content" || return 1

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
    ciip_write_new_report "${result_path}.txt" << EOF || return 1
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

점검 ID: ${inspection_id}${CIIP_REPORT_INSTANCE:+ (인스턴스 ${CIIP_REPORT_INSTANCE})}
직전 점검 ID: ${previous_id:-없음}
${service_state_text:-}${statement_status_text:-}담당자 진술: ${CIIP_STATEMENT:-}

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

# 문서 입력에서 추가한 마지막 줄바꿈만 제거하고 진술의 빈 줄은 보존한다.
ciip_load_statement() {
    local saved
    saved=$(cat && printf '.') || return 1
    saved=${saved%.}
    printf -v "$1" '%s' "${saved%$'\n'}"
}

ciip_statement_status() {
    if (( CIIP_INPUT_ENDED )); then
        if [[ -n "$CIIP_STATEMENT" ]]; then echo "입력 도중 종료"; else echo "입력 종료"; fi
    elif [[ -n "$CIIP_STATEMENT" ]]; then
        echo "답변"
    else
        echo "입력 건너뜀"
    fi
}

# 파일 기반 전수 보고서에서 검증이 끝난 단일 JSON 객체에 응답 상태를 기록한다.
ciip_record_file_statement_status() {
    local directory="$1" item="$2" state="$3"
    LC_ALL=C awk -v state="$state" '
        !written && /^[[:space:]]*\{/ {
            # 재점검 이력에서 객체 경계를 인식할 수 있도록 첫 줄을 보존한다.
            sub(/\{/, "{\n  \"operator_statement_status\": \"" state "\",")
            written=1
        }
        { print }
        END { if (!written) exit 1 }
    ' "$directory/output" > "$directory/annotated" || return 1
    mv "$directory/annotated" "$directory/output" || return 1
    printf '%s 응답 상태: %s\n' "$item" "$state" >> "$directory/summary"
}

# RESULTS_JSON 배열과 TXT_FILE을 사용하는 전수 보고서의 후속 인터뷰.
ciip_record_batch_statements() {
    local fields state entry interview_text=""
    local index record question statement_json item_label
    local CIIP_STATEMENT="" CIIP_INPUT_ENDED=0
    local slot='"operator_statement": ""'
    for index in "${!RESULTS_JSON[@]}"; do
        record=${RESULTS_JSON[index]}
        # Keep an existing response state, including an explicit skip with no text.
        [[ "$record" != *'"operator_statement_status":'* ]] || continue
        [[ "$record" == *'"final_result": "MANUAL"'* && "$record" == *"$slot"* ]] || continue
        item_label=$(printf '%s\n' "$record" | sed -n 's/^  "item_id": "\([^"]*\)",$/\1/p')
        CIIP_STATEMENT=""
        state="미질문"
        if (( ! CIIP_INPUT_ENDED )); then
            question=$(printf '%s\n' "$record" | sed -n 's/^    "summary": "\(.*\)",$/\1/p')
            ciip_read_statement "[$item_label] $question"
            state=$(ciip_statement_status)
        fi
        statement_json=""
        if [[ -n "$CIIP_STATEMENT" ]]; then
            statement_json=$(escape_json_string "$CIIP_STATEMENT")
        fi
        printf -v fields '"operator_statement": "%s",\n  "operator_statement_status": "%s"' "$statement_json" "$state"
        RESULTS_JSON[index]="${record%%"$slot"*}${fields}${record#*"$slot"}"
        # Keep response states and their answers together across shared filesystem writes.
        printf -v entry '\n[%s] 응답 상태: %s\n' "$item_label" "$state"
        interview_text+="$entry"
        if [[ -n "$CIIP_STATEMENT" ]]; then
            printf -v entry '[%s] 담당자 진술\n%s\n' "$item_label" "$CIIP_STATEMENT"
            interview_text+="$entry"
        fi
    done
    if [[ -n "$interview_text" ]]; then
        printf '%s' "$interview_text" >> "$TXT_FILE"
    fi
}

save_dual_result() {
    local statement_status="" statement_status_json="" statement_status_text=""
    local CIIP_STATEMENT="${13:-}" inspection_id inspection_sequence=1 previous_id="" previous_json=null previous
    LAST_SAVED_ITEM_ID=""
    # A script that records its commands reports them instead of a fixed label.
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -f "${CIIP_COMMAND_LOG:-}" ]]; then
        set -- "${@:1:6}" "$(command_report)" "${@:8}"
    fi
    inspection_id=$(new_inspection_id) || return 1
    previous=""
    if [[ "${CIIP_HISTORY_UNSCOPED:-0}" != 1 ]]; then
        previous=$(previous_inspection "$(get_hostname)" "$1" "${SCRIPT_DIR:-.}/${RESULT_DIR_BASE}") || return 1
    fi
    if [[ -n "$previous" ]]; then
        inspection_sequence=$(( ${previous%%$'\t'*} + 1 ))
        previous_id=${previous#*$'\t'}
        previous_json="\"$(escape_json_string "$previous_id")\""
    fi
    LAST_INSPECTION_ID="$inspection_id"
    # Only web platform libraries ship the service state note.
    local service_state="" service_state_json="" service_state_text=""
    if [[ -f "${SCRIPT_DIR:-.}/lib/web_service_state.sh" ]] && source "${SCRIPT_DIR:-.}/lib/web_service_state.sh"; then
        service_state=$(ciip_web_state) || service_state=""
    fi
    if [[ -n "$service_state" ]]; then
        printf -v service_state_json '\n  "service_state": "%s",' "$(escape_json_string "$service_state")"
        printf -v service_state_text '서비스 상태: %s\n' "$service_state"
    fi
    if ! is_runall_mode && [[ "$4" == MANUAL || -n "$CIIP_STATEMENT" ]]; then
        local CIIP_INPUT_ENDED=0
        if [[ -z "$CIIP_STATEMENT" ]]; then
            ciip_read_statement "[$1] $2 — $5"
        elif [[ "${14:-0}" == 1 ]]; then
            # Only an interruption of this saved answer counts, not EOF on a later field.
            CIIP_INPUT_ENDED=1
        fi
        statement_status=$(ciip_statement_status)
        printf -v statement_status_json '\n  "operator_statement_status": "%s",' "$statement_status"
        printf -v statement_status_text '응답 상태: %s\n' "$statement_status"
    fi
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        if [[ "$4" == MANUAL && -z "$CIIP_STATEMENT" ]]; then CIIP_STATEMENT="${CIIP_BATCH_STATEMENT:-}"; fi
        save_json_result "$@" || return $?
    else
        # History reads JSON, so publish it only after the TXT has finished.
        local text_path
        text_path=$(save_text_result "$@") || return 1
        if ! save_json_result "$@" >/dev/null; then
            rm -- "$text_path"
            return 1
        fi
        echo ""
        cat "${text_path}" || return $?
    fi
    LAST_SAVED_ITEM_ID="$1"
    LAST_SAVED_VERDICT="$4"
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
    if [[ -n "$LAST_SAVED_ITEM_ID" && "$LAST_SAVED_ITEM_ID" == "$item_id" ]]; then
        result="$LAST_SAVED_VERDICT"
    fi

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

init_runall_text_file() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"

    local hostname=$(get_hostname)
    local timestamp
    timestamp=$(new_inspection_id) || return 1
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/${RESULT_DIR_BASE}/${date_suffix}"

    # 결과 디렉토리 생성
    make_report_directory "${result_dir}" || return 1

    # 텍스트 파일 경로 설정 (전역 변수)
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    TXT_FILE="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.txt"

    # 헤더 생성
    ciip_write_new_report "${TXT_FILE}" << EOF || return 1
==============================================================================
KISA-CIIP-2026 Vulnerability Assessment Scripts
Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
==============================================================================

=================================================================
KISA 취약점 진단 시스템 - 전체 항목 진단 결과
=================================================================

카테고리: ${category}
플랫폼: ${platform}${CIIP_REPORT_INSTANCE:+ (인스턴스 ${CIIP_REPORT_INSTANCE})}
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
호스트네임: ${hostname}

-----------------------------------------------------------------
상세 진단 결과
-----------------------------------------------------------------
EOF

    # TXT_FILE 전역 변수 설정 (호출자에게 반환)
    printf '%s' "${TXT_FILE}"
}

append_runall_text_result() (
    umask go-rwx
    # The runner supplies pretty-printed records, one scalar per line. Decode
    # each JSON escape once so literal Windows paths and quoted text survive.
    LC_ALL=C awk '
        function decode(s,    out, esc) {
            while (match(s, /\\./)) {
                out = out substr(s, 1, RSTART - 1)
                esc = substr(s, RSTART + 1, 1)
                out = out ((esc in escapes) ? escapes[esc] : "\\" esc)
                s = substr(s, RSTART + 2)
            }
            return out s
        }
        BEGIN {
            escapes["n"] = "\n"; escapes["r"] = "\r"; escapes["t"] = "\t"
            escapes["\""] = "\""; escapes["\\"] = "\\"; escapes["/"] = "/"
            separator = "============================================================"
        }
        /^[[:space:]]*"[^"]+": *"/ {
            key = $0
            sub(/^[[:space:]]*"/, "", key)
            sub(/".*$/, "", key)
            text = $0
            sub(/^[[:space:]]*"[^"]+": *"/, "", text)
            sub(/",?[[:space:]]*$/, "", text)
            fields[key] = decode(text)
        }
        END {
            id = fields["item_id"]
            print "\n" separator
            print "[" id "]" fields["item_name"]
            print separator
            print "점검 ID: " (fields["inspection_id"] ? fields["inspection_id"] : "없음")
            print "직전 점검 ID: " (fields["previous_inspection_id"] ? fields["previous_inspection_id"] : "없음")
            print "[" id "-START]\n"
            print fields["summary"]
            print "\n[현황]\n1) 진단 확인"
            print "command: " fields["command"]
            print "command_result:\n" fields["command_result"]
            if (fields["service_state"] != "") print "서비스 상태: " fields["service_state"]
            print "\n[" id "-END]"
            print "\n[" id "]Result : " fields["final_result"]
            print "\n[참고]"
            print "진단 목적: " fields["purpose"]
            print "보안 위협: " fields["security_threat"]
            print "양호 기준: " fields["judgment_criteria_good"]
            print "취약 기준: " fields["judgment_criteria_bad"]
            print "조치 방법: " fields["remediation"]
            if (length(fields["operator_statement_status"])) {
                print "[" id "] 응답 상태: " fields["operator_statement_status"]
            }
            if (length(fields["operator_statement"])) {
                print "[" id "] 담당자 진술"
                print fields["operator_statement"]
            }
            print "\n" separator
        }
    ' <<< "$1" >> "$2"
)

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
            [[ "$1" =~ ^[A-Z][A-Z0-9]*-[0-9]{2}$ ]] || return 1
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
    local error_items_array=(${failed_ids[@]+"${failed_ids[@]}"})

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
    local result_dir="${script_dir}/${RESULT_DIR_BASE}/${date_suffix}"

    # 결과 디렉토리 생성
    make_report_directory "${result_dir}" || return 1

    # 통계를 텍스트 파일에 append
    if [ -n "${TXT_FILE:-}" ] && [ -f "${TXT_FILE}" ]; then
        local good_rate=0
        if [ "$total_items" -gt 0 ]; then
            good_rate=$(awk "BEGIN {printf \"%.1f\", ($good_count * 100.0) / $total_items}")
        fi

        # Bash before 4.4 treats direct expansion of empty arrays as unset under nounset.
        cat >> "${TXT_FILE}" << EOF || return 1

-----------------------------------------------------------------
진단 통계
-----------------------------------------------------------------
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
        cat >> "${TXT_FILE}" << EOF || return 1

=================================================================
진단 시간: $(date '+%Y-%m-%d %H:%M:%S')
=================================================================
EOF
        echo "📄 통합 텍스트 결과 완료: ${TXT_FILE}"
    fi

    # JSON 통합 결과 생성
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    local json_file
    if [[ -n "${TXT_FILE:-}" ]]; then
        json_file="${TXT_FILE%.txt}.json"
    else
        timestamp=$(new_inspection_id) || return 1
        json_file="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.json"
    fi

    # 최종 JSON 생성
    (
        umask go-rwx
        set -C
        exec > "$json_file" || exit 1
        # Preserve the path even if Bash 3.2 unwinds locals before EXIT.
        local cleanup
        printf -v cleanup 'rm -- %q' "$json_file"
        trap "$cleanup" EXIT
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
        if [[ -n "${CIIP_REPORT_INSTANCE:-}" ]]; then
            printf '  "instance": "%s",\n' "$(escape_json_string "$CIIP_REPORT_INSTANCE")"
        fi
        if (( ${#failed_ids[@]} )); then
            echo '  "execution_errors": ['
            local index
            for ((index=0; index<${#failed_ids[@]}; index++)); do
                (( index == 0 )) || printf ',\n'
                printf '    {"item_id":"%s","reason":"check failed or returned no valid result"}' "${failed_ids[index]}"
            done
            printf '\n  ],\n'
        elif [[ "${WEB_STRICT_BATCH:-0}" == 1 ]]; then
            echo '  "execution_errors": [],'
        fi
        echo "  \"items\": ["
        local first=true
        for json_obj in ${results_json_array[@]+"${results_json_array[@]}"}; do
            if [ "$first" = true ]; then
                first=false
            else
                echo ","
            fi
            printf '%s\n' "$json_obj" | sed 's/^/    /' || exit 1
        done
        echo ""
        echo "  ]"
        echo "}" || exit 1
        trap - EXIT
    ) || return 1

    REPORT_PATH="$json_file"
    echo "📊 통합 JSON 결과 저장: ${json_file}"
}

CIIP_COMMAND_LOG=""
# Report `command` field: what actually ran. Collectors often run inside $(...),
# so a private temporary file carries the record back to the caller.
command_log_start() {
    CIIP_COMMAND_LOG="$(mktemp 2>/dev/null)" && [[ -f "$CIIP_COMMAND_LOG" ]] && return 0
    # AIX may lack mktemp and HP-UX's may only print a name.
    local candidate="${TMPDIR:-/tmp}/ciip-command.$$.$RANDOM$RANDOM"
    CIIP_COMMAND_LOG=""
    if (umask 077; set -C; : > "$candidate") 2>/dev/null; then CIIP_COMMAND_LOG=$candidate; fi
}

# Record one command immediately before running it. Never changes the outcome.
command_ran() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local entry="${1//$'\n'/ }"
    printf '%s\n' "${entry//[[:cntrl:]]/?}" >> "$CIIP_COMMAND_LOG" 2>/dev/null || true
}

# Print the recorded commands once each, or why nothing ran. Call once, when saving.
command_report() {
    local line all=""
    if [[ -z "${CIIP_COMMAND_LOG:-}" || ! -r "${CIIP_COMMAND_LOG:-}" ]]; then
        printf '실행 명령 기록 불가'
        return 0
    fi
    while IFS= read -r line; do
        [[ "; $all; " == *"; $line; "* ]] || all="${all:+$all; }$line"
    done < "$CIIP_COMMAND_LOG"
    rm -f -- "$CIIP_COMMAND_LOG"
    printf '%s' "${all:-실행 없음: ${1:-수집 명령을 실행하지 않음}}"
}
