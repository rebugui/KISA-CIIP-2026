#!/bin/bash
# @Last Updated: 2026-12-21
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/altibase.sh" || exit 1
altibase_target || exit 1
platform=Altibase
items=(D-01 D-02 D-03 D-04 D-05 D-06 D-07 D-09 D-10 D-11 D-17 D-18 D-20 D-21 D-25 D-26)

source "$SCRIPT_DIR/lib/bounded_check.sh" || exit 1

process_item_json() {
    local operation="$1" path="$2" directory="$3"
    shift 3
    [[ -r "$path" && -f "$path" ]] || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$path" 2>/dev/null | wc -c >/dev/null || return 1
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
        # Validate structural and typed verdict fields before retaining the original JSON.
        function json_value(depth, field,    ch, key, scalar, group, closing, k, keys, start) {
            space()
            if (depth > 128) fail()
            ch = substr(input, pos, 1)
            if (depth == 1 && field == "operator_statement" && ch != "\"") fail()
            if (ch == "{" || ch == "[") {
                group = ch == "{"
                closing = group ? "}" : "]"
                pos++

                space()
                if (!take(closing)) {
                    do {
                        if (group) {
                            space()
                            key = string()

                            if ((key in keys) || !take(":")) fail()
                            keys[key] = 1

                        }
                        if (depth == 0 && group) k = key
                        else if (depth == 1 && group && field == "inspection" && (key == "status" || key == "summary")) k = "inspection." key
                        else k = ""

                        json_value(depth+1, k)

                        if (!take(",")) break

                    } while (1)
                    if (!take(closing)) fail()
                }

                return
            }
            if (ch == "\"") {
                start = pos
                scalar = string()
                if (depth == 1 && field == "operator_statement") {
                    original_statement = scalar
                    statement_start = start
                    statement_end = pos - 1
                }
                if (depth == 2 && field == "inspection.summary") summary = scalar
                if (depth == 1 && field == "item_id") actual_id = scalar
                if (depth == 1 && field == "final_result") verdict = scalar
                if (depth == 2 && field == "inspection.status") status = scalar
            } else {
                if (!match(substr(input, pos), /^(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([Ee][+-]?[0-9]+)?)/)) fail()
                pos += RLENGTH
            }

        }
        BEGIN {
            split(ENVIRON["CIIP_ITEM_IDS"], items, " ")
            for (i in items) allowed[items[i]] = 1
            escapes["\""] = "\""; escapes["\\"] = "\\"; escapes["/"] = "/"
            escapes["b"] = "\b"; escapes["f"] = "\f"; escapes["n"] = "\n"
            escapes["r"] = "\r"; escapes["t"] = "\t"
        }
        { input = input $0 "\n" }
        END {
            pos = 1
            if (operation == "record" || operation == "statement") {
                space()
                if (substr(input, pos, 1) != "{") fail()
                opening = pos
                json_value(0, "")
                space()
                if (pos <= length(input)) fail()
                if (actual_id != ENVIRON["CIIP_ITEM_IDS"]) exit 2
                expected["GOOD"] = "양호"; expected["VULNERABLE"] = "취약"
                expected["MANUAL"] = "수동진단"; expected["N/A"] = "N/A"
                if (!(verdict in expected)) exit 3
                if (status != expected[verdict]) exit 4
                if (operation == "statement") {
                    if (verdict != "MANUAL") fail()
                    file = ENVIRON["CIIP_ARGV_DIR"] "/statement.json"
                    if ((getline statement < file) != 1) fail()
                    close(file)
                    if (statement_start) {
                        previous = substr(input, statement_start+1, statement_end-statement_start-1)
                        if (length(previous)) statement = previous "\\n" statement
                        printf "%s%s%s", substr(input,1,statement_start), statement, substr(input,statement_end)
                    } else {
                        printf "%s\"operator_statement\":\"%s\",%s", substr(input,1,opening), statement, substr(input,opening+1)
                    }
                    exit
                }
                printf "%s", original_statement > (ENVIRON["CIIP_ARGV_DIR"] "/original-statement")
                print verdict > (ENVIRON["CIIP_ARGV_DIR"] "/verdict")
                print summary > (ENVIRON["CIIP_ARGV_DIR"] "/detail")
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

workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
if [[ -n "${CIIP_RUN_ALL_ARGUMENTS:-}" ]] &&
    ! process_item_json arguments "$CIIP_RUN_ALL_ARGUMENTS" "$workspace" "${items[@]}"; then
    echo "Invalid CIIP_RUN_ALL_ARGUMENTS: use an object of item IDs to argument lists." >&2
    exit 1
fi

run_item() (
    local id="$1" script="${1//-/}_check.sh" arg
    args=()
    if [[ -f "$workspace/$id" ]]; then
        while IFS= read -r -d '' arg; do args+=("$arg"); done < "$workspace/$id"
    fi
    if [[ -e "$workspace/rejected-$id" ]]; then export CIIP_ALTIBASE_SCOPE_REJECTED=1; fi
    altibase_apply_input "$id" "$workspace" forward
    ciip_bounded_check 30 env DBMS_RUNALL_MODE=1 bash "$SCRIPT_DIR/$script" ${args[@]+"${args[@]}"} </dev/null
)

altibase_import "$workspace" "${items[@]}"
altibase_auto_catalog "$workspace" "${items[@]}"

# Finish every automatic check before asking for any DBA or interview evidence.
for id in "${items[@]}"; do
    status=0
    run_item "$id" > "$workspace/auto-$id" 2>/dev/null || status=$?
    printf '%s\n' "$status" > "$workspace/status-$id"
    if (( status == 0 )) && process_item_json record "$workspace/auto-$id" "$workspace" "$id" &&
       [[ "$(cat "$workspace/verdict")" == MANUAL ]]; then
        : > "$workspace/manual-$id"
    fi
done
original_target="${CIIP_ALTIBASE_TARGET:-}"
for id in "${items[@]}"; do
    if [[ -f "$workspace/manual-$id" ]]; then altibase_ask_target; break; fi
done
if [[ "$original_target" != "${CIIP_ALTIBASE_TARGET:-}" ]]; then
    altibase_import "$workspace" "${items[@]}"
    altibase_auto_catalog "$workspace" "${items[@]}"
fi
for id in "${items[@]}"; do
    if [[ -f "$workspace/manual-$id" && ! -f "$workspace/eof" ]]; then
        altibase_collect "$id" "$workspace"
    fi
done

final_item() {
    local id="$1" field status
    if [[ "$original_target" != "${CIIP_ALTIBASE_TARGET:-}" ]]; then run_item "$id"; return; fi
    for field in $(altibase_fields "$id"); do
        if [[ -f "$workspace/$field" && -f "$workspace/manual-$id" ]]; then
            run_item "$id"
            return
        fi
    done
    IFS= read -r status < "$workspace/status-$id"
    cat "$workspace/auto-$id"
    return "$status"
}

good=0 vulnerable=0 manual=0 excluded=0 errors=0
: > "$workspace/items"
: > "$workspace/errors"
: > "$workspace/summary"
for id in "${items[@]}"; do
    script="${id//-/}_check.sh"
    reason=""
    if [[ ! -f "$SCRIPT_DIR/$script" ]]; then
        reason="missing script"
    elif final_item "$id" > "$workspace/output" 2>/dev/null; then
        if process_item_json record "$workspace/output" "$workspace" "$id"; then
            IFS= read -r verdict < "$workspace/verdict"
            if [[ "$verdict" == MANUAL ]]; then
                interview_state="미질문"
                CIIP_STATEMENT=""
                if [[ -s "$workspace/statement-$id" ]]; then
                    ciip_load_statement CIIP_STATEMENT < "$workspace/statement-$id" || exit 1
                    interview_state="답변"
                    if [[ -f "$workspace/interrupted-$id" ]]; then interview_state="입력 도중 종료"; fi
                elif [[ ! -e "$workspace/eof" ]]; then
                    ciip_read_statement "[$id] $(cat "$workspace/detail")"
                    interview_state=$(ciip_statement_status)
                    (( ! CIIP_INPUT_ENDED )) || : > "$workspace/eof"
                fi
                if [[ -n "$CIIP_STATEMENT" ]]; then
                    escape_json_string "$CIIP_STATEMENT" > "$workspace/statement.json"
                    process_item_json statement "$workspace/output" "$workspace" "$id" > "$workspace/annotated" || exit 1
                    mv "$workspace/annotated" "$workspace/output"
                fi
                if [[ -s "$workspace/original-statement" || -n "$CIIP_STATEMENT" ]]; then
                    {
                        printf '%s 담당자 진술: ' "$id"
                        if [[ -s "$workspace/original-statement" ]]; then
                            cat "$workspace/original-statement"
                            printf '\n'
                        fi
                        if [[ -n "$CIIP_STATEMENT" ]]; then printf '%s\n' "$CIIP_STATEMENT"; fi
                    } >> "$workspace/summary"
                fi
            fi
            if [[ "$verdict" == MANUAL ]]; then
                ciip_record_file_statement_status "$workspace" "$id" "$interview_state" || exit 1
            fi
            case "$verdict" in
                GOOD) good=$((good+1)) ;;
                VULNERABLE) vulnerable=$((vulnerable+1)) ;;
                MANUAL) manual=$((manual+1)) ;;
                N/A) excluded=$((excluded+1)) ;;
            esac
            if [[ -s "$workspace/items" ]]; then printf ',\n' >> "$workspace/items"; fi
            sed 's/^/    /' "$workspace/output" >> "$workspace/items"
            sed -n 's/^  "\(inspection_id\|previous_inspection_id\)": \(.*\),$/\1: \2/p' "$workspace/output" >> "$workspace/summary"
            printf '%s %s ' "$id" "$verdict" >> "$workspace/summary"
            cat "$workspace/detail" >> "$workspace/summary"
        else
            status=$?
            case "$status" in
                2) reason="wrong or missing item_id" ;;
                3) reason="invalid final_result" ;;
                4) reason="inspection.status does not match final_result" ;;
                *) reason="unable to read a JSON result" ;;
            esac
        fi
    else
        status=$?
        reason="exit status $status"
        [[ "$status" != 137 && "$status" != 124 ]] || reason="timed out"
    fi
    if [[ -n "$reason" ]]; then
        if (( errors )); then printf ',\n' >> "$workspace/errors"; fi
        printf '{"item_id":"%s","reason":"%s"}' "$id" "$reason" >> "$workspace/errors"
        printf '%s ERROR %s\n' "$id" "$reason" >> "$workspace/summary"
        errors=$((errors+1))
    fi
done

host=$(hostname 2>/dev/null || uname -n)
stamp=$(date '+%Y%m%d_%H%M%S')
created=$(date '+%Y-%m-%dT%H:%M:%S%z')
report_dir="$SCRIPT_DIR/$RESULT_DIR_BASE/${stamp%_*}"
mkdir -p "$report_dir"
# Reserve a unique basename for overlapping runs in the same second.
while :; do
    marker=$(mktemp "$report_dir/${host//[^A-Za-z0-9_.-]/_}_DBMS_${platform}_all_results_${stamp}_XXXXXX")
    if [[ ! -e "$marker.txt" && ! -e "$marker.json" ]]; then break; fi
    rm -f -- "$marker"
done
base=$marker
trap 'rm -rf -- "$workspace"; rm -f -- "$marker" "$marker.text-tmp"' EXIT
{
    printf '{"category":"DBMS","platform":"%s","runtime":"sh","total_items":%d,\n' "$platform" "${#items[@]}"
    printf '"good_items":%d,"vulnerable_items":%d,"manual_items":%d,"not_applicable_items":%d,"error_items":%d,\n' "$good" "$vulnerable" "$manual" "$excluded" "$errors"
    printf '"timestamp":"%s","hostname":"%s",\n' "$created" "${host//[^A-Za-z0-9_.-]/_}"
    printf '  "items": [\n'; cat "$workspace/items"
    printf '],\n"execution_errors":['; cat "$workspace/errors"; printf ']\n}\n'
} > "$marker"
{
    printf '%s 전체 진단 결과 (%d/%d)\n' "$platform" "$((${#items[@]}-errors))" "${#items[@]}"
    cat "$workspace/summary"
} > "$marker.text-tmp"
mv "$marker.text-tmp" "$base.txt"
if ! mv "$marker" "$base.json"; then rm -f -- "$base.txt"; exit 1; fi
printf '%s.json\n' "$base"
(( errors == 0 ))
