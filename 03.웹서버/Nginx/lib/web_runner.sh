#!/bin/bash
# 웹서버 점검의 인자 전달, 진술 입력, 전수 보고서 생성.

source "$SCRIPT_DIR/lib/bounded_check.sh" || exit 1

run_bounded_check() (
    ciip_bounded_item "$web_workspace" 30 env "$mode=1" bash "$@"
)

run_single_check() {
    local item_id="$1"
    local script_file="${SCRIPT_DIR}/${item_id//-/}_check.sh"
    local tmp_output="$web_workspace/item-output"

    # 스크립트 파일 존재 확인
    if [ ! -f "$script_file" ]; then
        echo "[WARN] 스크립트 파일 없음: ${script_file}" >&2
        FAILED_ITEMS+=("$item_id")
        rm -f "$tmp_output"
        return 0
    fi

    # 진단 스크립트 실행 (출력 캡처)
    local exit_code=0

    # run_all 모드 설정 후 스크립트 실행
    local -a arguments=()
    local argument
    if [[ -n "${arguments_dir:-}" && -f "$arguments_dir/$item_id" ]]; then
        while IFS= read -r -d '' argument; do
            arguments+=("$argument")
        done < "$arguments_dir/$item_id"
    fi
    if [[ -n "${CIIP_RUN_ALL_ARGUMENTS:-}" || "${WEB_STRICT_BATCH:-0}" == 1 ]]; then
        run_bounded_check "$script_file" ${arguments[@]+"${arguments[@]}"} < /dev/null > "$tmp_output" 2>/dev/null || exit_code=$?
    else
        env "$mode=1" bash "$script_file" ${arguments[@]+"${arguments[@]}"} < /dev/null > "$tmp_output" 2>/dev/null || exit_code=$?
    fi


    # 결과 JSON 파싱 (stdout 캡처에서 추출)
    local json_output=""
    local final_result=""
    local summary=""
    local item_name=""
    local reported_id=""

    local validation=legacy_record
    [[ -z "${arguments_dir:-}" && "${WEB_STRICT_BATCH:-0}" != 1 ]] || validation=record
    json_output=$(process_item_json "$validation" "$tmp_output" "" "$item_id") || json_output=""

    if [ -n "$json_output" ]; then
        # JSON 필드 추출
        final_result=$(printf '%s\n' "$json_output" 2>/dev/null | sed -nE 's/^[[:space:]]*"final_result":[[:space:]]*"([^"]*)".*/\1/p' | head -1 || echo "")
        # Decode with the same JSON parser; render controls visibly to retain
        # the existing one-line name/summary layout without terminal escapes.
        {
            IFS= read -r item_name || :
            IFS= read -r summary || :
        } < <(process_item_json console_fields "$tmp_output" "" "$item_id")

        reported_id=$(sed -nE 's/^[[:space:]]*"item_id":[[:space:]]*"([^"]+)".*/\1/p' <<< "$json_output" | head -1 || :)
    fi

    # 결과 확인
    if [[ $exit_code -eq 0 && "$reported_id" == "$item_id" &&
          "$final_result" =~ ^(GOOD|VULNERABLE|MANUAL|N/A)$ ]]; then
        RESULTS_JSON+=("$json_output")
        PASSED_ITEMS+=("$item_id")
    else
        FAILED_ITEMS+=("$item_id")
        json_output=""
        final_result="ERROR"
        summary="유효한 점검 결과를 받지 못했습니다."
        exit_code=1
    fi

    # PC 형식으로 CLI 출력 (간단한 요약만)
    echo "==================================================================="
    echo "진단 항목: ${item_id} (${current}/${TOTAL_ITEMS})"
    echo "==================================================================="
    printf '진단 항목: %s - %s\n' "$item_id" "$item_name"
    printf '%s\n' "$summary"
    echo "  > 진단 완료: ${final_result}"
    echo ""

    # 텍스트 파일에 결과 append
    if [ -n "${json_output}" ] && [ -n "${TXT_FILE:-}" ]; then
        append_runall_text_result "$json_output" "$TXT_FILE" || {
            echo "[ERROR] ${item_id} TXT 보고서 기록 실패" >&2
            rm -f "$tmp_output"
            return 2
        }
    fi

    # 임시 파일 삭제
    rm -f "$tmp_output"

    return $exit_code
}

# ============================================================================
# 메인 실행
# ============================================================================

# Decode an object of item IDs to argument arrays in a private directory.
# NUL framing preserves empty strings, quotes, newlines and shell metacharacters.
process_item_json() {
    local operation="$1" path="$2" directory="$3"
    shift 3
    CIIP_ARGV_DIR="$directory" CIIP_ITEM_IDS="$*" LC_ALL=C awk -v operation="$operation" '
        function fail() { exit 1 }
        function space() { while (substr(input, pos, 1) ~ /^[ \t\r\n]$/) pos++ }
        function take(char) {
            space()
            if (substr(input, pos, 1) != char) return 0
            pos++
            return 1
        }
        function hex4(    i, digit, value) {
            for (i = 0; i < 4; i++) {
                digit = index("0123456789abcdef", tolower(substr(input, pos++, 1))) - 1
                if (digit < 0 || pos > length(input) + 1) fail()
                value = 16 * value + digit
            }
            return value
        }
        function utf8(n) {
            if (n < 128) return sprintf("%c", n)
            if (n < 2048) return sprintf("%c%c", 192 + int(n / 64), 128 + n % 64)
            if (n < 65536) return sprintf("%c%c%c", 224 + int(n / 4096), 128 + int(n / 64) % 64, 128 + n % 64)
            return sprintf("%c%c%c%c", 240 + int(n / 262144), 128 + int(n / 4096) % 64, 128 + int(n / 64) % 64, 128 + n % 64)
        }
        function string(    c, value, n, low, escaped) {
            if (!take("\"")) fail()
            while (pos <= length(input)) {
                c = substr(input, pos++, 1)
                if (c == "\"") return value
                if (c ~ /[[:cntrl:]]/ && c != "\177") fail()
                if (c == "\\") {
                    escaped = substr(input, pos++, 1)
                    if (escaped == "u") {
                        n = hex4()
                        if (n >= 55296 && n <= 56319) {
                            if (substr(input, pos, 2) != "\\u") fail()
                            pos += 2
                            low = hex4()
                            if (low < 56320 || low > 57343) fail()
                            n = 65536 + (n - 55296) * 1024 + low - 56320
                        }
                        if (!n || (n >= 56320 && n <= 57343)) fail()
                        c = utf8(n)
                    } else if (escaped in escapes) c = escapes[escaped]
                    else fail()
                }
                value = value c
            }
            fail()
        }
        function console_text(value,    i, c, out) {
            for (i = 1; i <= length(value); i++) {
                c = substr(value, i, 1)
                out = out ((c in visible_controls) ? visible_controls[c] : c)
            }
            return out
        }
        function spaces(depth,    text) { while (depth-- > 0) text = text "  "; return text }
        # Emit a validated object with field boundaries usable by the report writer.
        function json_value(depth, field,    ch, key, token, start, scalar, group, closing, k, keys, value_start) {
            space()
            if (depth > 128) fail()
            ch = substr(input, pos, 1)
            if (ch == "{" || ch == "[") {
                group = ch == "{"
                closing = group ? "}" : "]"
                pos++
                formatted = formatted ch "\n"
                space()
                if (!take(closing)) {
                    do {
                        if (group) {
                            space()
                            start = pos
                            key = string()
                            token = substr(input, start, pos-start)
                            if ((key in keys) || !take(":")) fail()
                            keys[key] = 1
                            formatted = formatted spaces(depth+1) token ": "
                        }
                        if (depth == 0 && group) k = key
                        else if (depth == 1 && group && field == "inspection" && (key == "status" || key == "summary")) k = "inspection." key
                        else k = ""
                        value_start = length(formatted) + 1
                        json_value(depth+1, k)
                        if (depth == 0 && key != "item_id" && key != "final_result")
                            extra = extra ",\n  " token ": " substr(formatted, value_start)
                        if (!take(",")) break
                        formatted = formatted ",\n"
                    } while (1)
                    if (!take(closing)) fail()
                }
                formatted = formatted "\n" spaces(depth) closing
                return
            }
            start = pos
            if (ch == "\"") {
                scalar = string()
                if (depth == 1 && field == "item_name") console_name = scalar
                if (depth == 2 && field == "inspection.summary") console_summary = scalar
                if (depth == 1 && field == "item_id") actual_id = scalar
                if (depth == 1 && field == "final_result") verdict = scalar
                if (depth == 2 && field == "inspection.status") status = scalar
            } else {
                if (!match(substr(input, pos), /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?)/)) fail()
                if (operation == "config" && tolower(sprintf("%g",substr(input,pos,RLENGTH)+0)) ~ /inf|nan/) fail()
                pos += RLENGTH
            }
            formatted = formatted substr(input, start, pos-start)
        }
        BEGIN {
            for (i = 1; i < 32; i++) visible_controls[sprintf("%c", i)] = sprintf("\\u%04x", i)
            visible_controls[sprintf("%c", 127)] = "\\u007f"
            visible_controls["\n"] = "\\n"; visible_controls["\r"] = "\\r"
            visible_controls["\t"] = "\\t"; visible_controls["\b"] = "\\b"; visible_controls["\f"] = "\\f"
            split(ENVIRON["CIIP_ITEM_IDS"], items, " ")
            for (i in items) allowed[items[i]] = 1
            escapes["\""] = "\""; escapes["\\"] = "\\"; escapes["/"] = "/"
            escapes["b"] = "\b"; escapes["f"] = "\f"; escapes["n"] = "\n"
            escapes["r"] = "\r"; escapes["t"] = "\t"
        }
        { input = input $0 "\n" }
        END {
            pos = 1
            if (operation == "config") { json_value(0,""); space(); if (pos<=length(input)) fail(); exit }
            if (operation == "record" || operation == "legacy_record" || operation == "console_fields") {
                count = split(input, lines, "\n")
                for (i = 1; i <= count; i++) {
                    if (lines[i] ~ /^[ \t\r]*[{]/) {
                        if (found++) fail()
                        json_value(0, "")
                        if (substr(input, pos) !~ /^[ \t\r]*\n/) fail()
                        if (actual_id != ENVIRON["CIIP_ITEM_IDS"]) fail()
                        expected["GOOD"] = "양호"; expected["VULNERABLE"] = "취약"
                        expected["MANUAL"] = "수동진단"; expected["N/A"] = "N/A"
                        if (!(verdict in expected) || ((operation == "record" || status != "") && status != expected[verdict])) fail()
                        # Skip the parsed record, including multiline nested containers.
                        while (line_start + length(lines[i]) + 1 < pos) {
                            line_start += length(lines[i++]) + 1
                        }
                    }
                    line_start += length(lines[i]) + 1
                    pos = line_start + 1
                }
                if (found != 1) fail()
                if (operation == "console_fields") {
                    printf "%s\n%s\n", console_text(console_name), console_text(console_summary)
                    exit
                }
                # Put validated root fields first for the line-oriented TXT renderer.
                printf "{\n  \"item_id\": \"%s\",\n  \"final_result\": \"%s\"%s\n}\n", actual_id, verdict, extra
                exit
            }
            if (!take("{")) fail()
            if (!take("}")) {
                do {
                    id = string()
                    if (!(id in allowed) || seen[id]++ || !take(":") || !take("[")) fail()
                    if (!take("]")) {
                        output = ENVIRON["CIIP_ARGV_DIR"] "/" id
                        do {
                            value = string()
                            printf "%s%c", value, 0 > output
                        } while (take(","))
                        if (close(output) != 0 || !take("]")) fail()
                    }
                } while (take(","))
                if (!take("}")) fail()
            }
            space()
            if (pos <= length(input)) fail()
        }
    ' < "$path"
}

run_all() {
    echo ""
    echo "=============================================================================="
    echo "KISA-CIIP-2026 Vulnerability Assessment Scripts"
    echo "Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved."
    echo "=============================================================================="
    echo ""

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

    # 텍스트 파일 초기화 (result_manager.sh 함수 사용)
    TXT_FILE=$(init_runall_text_file "${CATEGORY}" "${PLATFORM}" "${SCRIPT_DIR}") || {
        echo "[ERROR] TXT 보고서 초기화 실패" >&2
        return 1
    }

    # 진단 시작 시간
    local start_time=$(date +%s)

    # 각 항목 진단 실행
    local current=0
    for item_id in "${DIAGNOSIS_ITEMS[@]}"; do
        current=$((current + 1))

        if run_single_check "$item_id"; then
            :
        else
            # 점검 오류는 집계하되 보고서 쓰기 오류는 즉시 중단한다.
            [[ $? -ne 2 ]] || return 1
            echo "[WARN] ${item_id} 진단 실패" >&2
        fi
    done

    # 자동 수집을 모두 마친 후 수동진단 항목의 진술만 추가한다.
    ciip_record_batch_statements || {
        echo "[ERROR] 담당자 응답 저장 실패" >&2
        return 1
    }

    # 진단 종료 시간
    local end_time=$(date +%s)
    local total_duration=$((end_time - start_time))

    # 통합 결과 파일 생성 (result_manager.sh 함수 사용)
    create_runall_aggregated_results \
        "${CATEGORY}" \
        "${PLATFORM}" \
        "${SCRIPT_DIR}" \
        "${TOTAL_ITEMS}" \
        --failed-items ${FAILED_ITEMS[@]+"${FAILED_ITEMS[@]}"} -- \
        ${RESULTS_JSON[@]+"${RESULTS_JSON[@]}"} || {
        echo "[ERROR] 통합 보고서 저장 실패" >&2
        return 1
    }

    echo ""
    echo "==================================================================="
    echo "전체 진단 완료"
    echo "==================================================================="
    echo "총 소요 시간: ${total_duration}초 ($((total_duration / 60))분)"
    echo "성공: ${#PASSED_ITEMS[@]}개"
    echo "실패: ${#FAILED_ITEMS[@]}개"
    echo "==================================================================="
    echo ""
    echo "[완료] 전체 진단 완료"
    echo ""

    (( ${#FAILED_ITEMS[@]} == 0 ))
}


main() {
    local arguments_dir="" status=0 REPORT_PATH=""
    web_workspace=$(mktemp -d) || return 1
    trap 'rm -rf -- "$web_workspace"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ -z "${CIIP_RUN_ALL_ARGUMENTS:-}" ]]; then
        if [[ "${WEB_STRICT_BATCH:-0}" == 1 ]]; then
            run_all "$@" >&2 || status=$?
            [[ -z "$REPORT_PATH" ]] || printf '%s\n' "$REPORT_PATH"
            return "$status"
        fi
        run_all "$@"
        return
    fi

    arguments_dir="$web_workspace"
    if ! process_item_json arguments "$CIIP_RUN_ALL_ARGUMENTS" "$arguments_dir" "${DIAGNOSIS_ITEMS[@]}"; then
        echo "Invalid CIIP_RUN_ALL_ARGUMENTS: use an object of item IDs to argument lists." >&2
        return 1
    fi
    CATEGORY="$runner_category" run_all "$@" >&2 || status=$?
    if [[ -n "${REPORT_PATH:-}" ]]; then
        printf '%s\n' "$REPORT_PATH"
    fi
    return "$status"
}
