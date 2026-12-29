#!/bin/bash
# Aggregate the product roster and review missing evidence after automatic checks.
dbms_batch_cleanup() {
    trap '' INT TERM HUP
    dbms_batch_log_clear
    if [[ -n "$workspace" ]]; then rm -rf -- "$workspace"; fi
    if [[ -n "$marker" ]]; then rm -f -- "$marker" "$marker.text-tmp"; fi
    ciip_tmp_cleanup
}

workspace=""
marker=""
trap 'dbms_batch_cleanup' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# Bash may dispatch TERM before it assigns the output of mktemp.
dbms_batch_reserve() {
    local pending=0 status=0
    trap 'pending=130' INT
    trap 'pending=143' TERM
    trap 'pending=129' HUP
    if [[ "$1" == -d ]]; then
        workspace=$(mktemp -d) || status=$?
    else
        marker=$(mktemp "$1") || status=$?
    fi
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    if (( pending )); then exit "$pending"; fi
    return "$status"
}

process_item_json() {
    local operation="$1" path="$2" directory="$3"
    shift 3
    [[ -r "$path" && -f "$path" ]] || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$path" 2>/dev/null | wc -c >/dev/null || return 1
    CIIP_ARGV_DIR="$directory" CIIP_ITEM_IDS="$*" CIIP_JSON_OPERATION="$operation" LC_ALL=C awk '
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
            operation=ENVIRON["CIIP_JSON_OPERATION"]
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

ciip_require_batch_tools sed || exit 1
dbms_batch_reserve -d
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
    dbms_apply_input "$id" "$workspace"
    env DBMS_RUNALL_MODE=1 bash "$SCRIPT_DIR/$script" ${args[@]+"${args[@]}"} </dev/null
)

dbms_auto_catalog "$workspace" "${items[@]}"

# Finish every automatic check before asking for any DBA or interview evidence.
run_automatic_checks() {
    local id status
    for id in "${items[@]}"; do
        rm -f -- "$workspace/manual-$id"
        status=0
        ciip_run_item run_item "$id" > "$workspace/auto-$id" 2>/dev/null || status=$?
        printf '%s\n' "$status" > "$workspace/status-$id"
        if (( status == 0 )) && process_item_json record "$workspace/auto-$id" "$workspace" "$id"; then
            ciip_show_item < "$workspace/auto-$id"
            if [[ "$(cat "$workspace/verdict")" == MANUAL ]]; then : > "$workspace/manual-$id"; fi
        else
            ciip_render_failed_item "$id" "$(ciip_batch_error_reason "$id" "$status" "$?")" >&2 || :
        fi
    done
}
run_automatic_checks
original_target="$DBMS_TARGET"
for id in "${items[@]}"; do
    if [[ -f "$workspace/manual-$id" ]]; then dbms_ask_target "${items[@]}"; break; fi
done
if [[ "$original_target" != "$DBMS_TARGET" ]]; then
    dbms_auto_catalog "$workspace" "${items[@]}"
    run_automatic_checks
fi
for id in "${items[@]}"; do
    if [[ -f "$workspace/manual-$id" && ! -f "$workspace/eof" ]]; then
        dbms_collect "$id" "$workspace"
    fi
done

final_item() {
    local id="$1" field status
    for field in $(dbms_fields "$id"); do
        if [[ -f "$workspace/$field" && -f "$workspace/manual-$id" ]]; then
            ciip_run_item run_item "$id"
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
: > "$workspace/blocks"
: > "$workspace/verdicts"
for id in "${items[@]}"; do
    script="${id//-/}_check.sh"
    reason=""
    if [[ ! -f "$SCRIPT_DIR/$script" ]]; then
        reason=$(ciip_batch_error_reason "$id" 0 0)
    elif final_item "$id" > "$workspace/output" 2>/dev/null; then
        if process_item_json record "$workspace/output" "$workspace" "$id"; then
            IFS= read -r verdict < "$workspace/verdict"
            interview_state="미질문"
            CIIP_STATEMENT=""
            if [[ -s "$workspace/statement-$id" ]]; then
                ciip_load_statement CIIP_STATEMENT < "$workspace/statement-$id" || exit 1
                interview_state="답변"
                if [[ -f "$workspace/interrupted-$id" ]]; then interview_state="입력 도중 종료"; fi
            elif [[ "$verdict" == MANUAL && ! -f "$workspace/eof" ]]; then
                if (( ! CIIP_INPUT_ENDED )); then ciip_show_item < "$workspace/output"; fi
                ciip_read_statement "[$id] $(cat "$workspace/detail")"
                interview_state=$(ciip_statement_status)
                (( ! CIIP_INPUT_ENDED )) || : > "$workspace/eof"
            fi
            if [[ -n "$CIIP_STATEMENT" ]]; then
                escape_json_string "$CIIP_STATEMENT" > "$workspace/statement.json"
                process_item_json statement "$workspace/output" "$workspace" "$id" > "$workspace/annotated" || exit 1
                mv "$workspace/annotated" "$workspace/output"
            fi
            if [[ "$verdict" == MANUAL || -n "$CIIP_STATEMENT" ]]; then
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
            { printf '\n'; ciip_render_item < "$workspace/output"; } >> "$workspace/blocks" || exit 1
            printf '%s %s\n' "$id" "$verdict" >> "$workspace/verdicts"
        else
            reason=$(ciip_batch_error_reason "$id" 0 "$?")
        fi
    else
        reason=$(ciip_batch_error_reason "$id" "$?" 0)
    fi
    if [[ -n "$reason" ]]; then
        printf '%s ERROR %s\n' "$id" "$reason" >&2
        if (( errors )); then printf ',\n' >> "$workspace/errors"; fi
        printf '{"item_id":"%s","reason":"%s"}' "$id" "$reason" >> "$workspace/errors"
        { printf '\n'; ciip_render_failed_item "$id" "$reason"; } >> "$workspace/blocks"
        printf '%s ERROR\n' "$id" >> "$workspace/verdicts"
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
    dbms_batch_reserve "$CIIP_TMP_ROOT/${host//[^A-Za-z0-9_.-]/_}_DBMS_${platform}_all_results_${stamp}_XXXXXX"
    base="$report_dir/${marker##*/}"
    if [[ ! -e "$base.txt" && ! -e "$base.json" ]]; then break; fi
    rm -f -- "$marker"
done
{
    printf '{"category":"DBMS","platform":"%s","runtime":"sh","total_items":%d,\n' "$platform" "${#items[@]}"
    printf '"good_items":%d,"vulnerable_items":%d,"manual_items":%d,"not_applicable_items":%d,"error_items":%d,\n' "$good" "$vulnerable" "$manual" "$excluded" "$errors"
    printf '"timestamp":"%s","hostname":"%s",\n' "$created" "${host//[^A-Za-z0-9_.-]/_}"
    if [[ "$DBMS_PRODUCT" == CUBRID && -n "$DBMS_TARGET" ]]; then
        printf '"requested_account_evidence_target":"%s",\n' "$DBMS_TARGET"
    fi
    printf '  "items": [\n'; cat "$workspace/items"
    printf '],\n"execution_errors":['; cat "$workspace/errors"; printf ']\n}\n'
} > "$marker"
ciip_report_batch_text DBMS "$platform" "${#items[@]}" "$workspace/blocks" "$workspace/verdicts" > "$marker.text-tmp"
mv "$marker.text-tmp" "$base.txt"
if ! mv "$marker" "$base.json"; then rm -f -- "$base.txt"; exit 1; fi
printf '%s.json\n' "$base"
(( errors == 0 ))
