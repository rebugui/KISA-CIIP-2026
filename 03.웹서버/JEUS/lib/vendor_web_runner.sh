# Sourced by the platform runner, which supplies SCRIPT_DIR, platform and items.
source "$SCRIPT_DIR/lib/results.sh" || exit 1
ciip_require_batch_tools || exit 1
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1
workspace=$(mktemp -d) || exit 1

batch_json() {
    local operation="$1" input="$2"
    shift 2
    [[ -f "$input" && -r "$input" ]] || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$input" | wc -c >/dev/null || return 1
    LC_ALL=C CIIP_ARGV_DIR="$workspace" CIIP_ITEM_IDS="$*" CIIP_JSON_OPERATION="$operation" \
        awk -f "$SCRIPT_DIR/lib/batch_json.awk" < "$input"
}

if [[ -n "${CIIP_RUN_ALL_ARGUMENTS:-}" ]] &&
    ! batch_json arguments "$CIIP_RUN_ALL_ARGUMENTS" "${items[@]}"; then
    echo 'Invalid CIIP_RUN_ALL_ARGUMENTS: use an object of item IDs to argument lists.' >&2
    exit 1
fi

run_item() (
    local id="$1" argument
    local -a arguments=()
    if [[ -f "$workspace/$id" ]]; then
        while IFS= read -r -d '' argument; do arguments+=("$argument"); done < "$workspace/$id"
    fi
    env WS_RUNALL_MODE=1 bash "$SCRIPT_DIR/${id//-/}_check.sh" ${arguments[@]+"${arguments[@]}"} </dev/null
)

good=0 vulnerable=0 manual=0 excluded=0 errors=0
: > "$workspace/items"
: > "$workspace/errors"
: > "$workspace/blocks"
: > "$workspace/verdicts"
# Collect all automatic results before asking the operator for statements.
for id in "${items[@]}"; do
    if [[ ! -f "$SCRIPT_DIR/${id//-/}_check.sh" ]]; then
        ciip_render_failed_item "$id" "$(ciip_batch_error_reason "$id" 0 0)" >&2 || :
        continue
    fi
    failure=0
    ciip_run_item run_item "$id" > "$workspace/auto-$id" 2>/dev/null || failure=$?
    printf '%s\n' "$failure" > "$workspace/status-$id"
    if (( failure == 0 )) && batch_json record "$workspace/auto-$id" "$id" 2>/dev/null; then
        ciip_show_item < "$workspace/auto-$id"
    else
        ciip_render_failed_item "$id" "$(ciip_batch_error_reason "$id" "$failure" "$?")" >&2 || :
    fi
done

CIIP_INPUT_ENDED=0
for id in "${items[@]}"; do
    reason=""
    if [[ ! -f "$workspace/status-$id" ]]; then
        reason=$(ciip_batch_error_reason "$id" 0 0)
    elif IFS= read -r failure < "$workspace/status-$id" && (( failure == 0 )); then
        mv -- "$workspace/auto-$id" "$workspace/output"
        if batch_json record "$workspace/output" "$id" 2>/dev/null; then
            IFS= read -r verdict < "$workspace/verdict"
            interview_state="미질문"
            if [[ "$verdict" == MANUAL && "$CIIP_INPUT_ENDED" == 0 ]]; then
                ciip_show_item < "$workspace/output"
                question=$(ciip_render_item summary < "$workspace/output") || question=""
                ciip_read_statement "[$id] $question"
                interview_state=$(ciip_statement_status)
                if [[ -n "$CIIP_STATEMENT" ]]; then
                    escape_json_string "$CIIP_STATEMENT" > "$workspace/statement.json"
                    batch_json statement "$workspace/output" "$id" > "$workspace/annotated" || exit 1
                    mv "$workspace/annotated" "$workspace/output"
                    batch_json record "$workspace/output" "$id" || exit 1
                fi
            fi
            if [[ "$verdict" == MANUAL ]]; then
                ciip_record_file_statement_status "$workspace" "$id" "$interview_state" || exit 1
            fi
            case "$verdict" in
                GOOD) good=$((good + 1)) ;;
                VULNERABLE) vulnerable=$((vulnerable + 1)) ;;
                MANUAL) manual=$((manual + 1)) ;;
                N/A) excluded=$((excluded + 1)) ;;
            esac
            if [[ -s "$workspace/items" ]]; then printf ',\n' >> "$workspace/items"; fi
            awk '{print "    " $0}' "$workspace/output" >> "$workspace/items"
            { printf '\n'; ciip_render_item < "$workspace/output"; } >> "$workspace/blocks" || exit 1
            printf '%s %s\n' "$id" "$verdict" >> "$workspace/verdicts"
        else
            reason=$(ciip_batch_error_reason "$id" 0 "$?")
        fi
    else
        reason=$(ciip_batch_error_reason "$id" "$failure" 0)
    fi
    if [[ -n "$reason" ]]; then
        if (( errors )); then printf ',\n' >> "$workspace/errors"; fi
        printf '{"item_id":"%s","reason":"%s"}' "$id" "$reason" >> "$workspace/errors"
        { printf '\n'; ciip_render_failed_item "$id" "$reason"; } >> "$workspace/blocks"
        printf '%s ERROR\n' "$id" >> "$workspace/verdicts"
        errors=$((errors + 1))
    fi
done

host=$(get_hostname) || exit 1
label=${host//[^A-Za-z0-9_.-]/_}
# Escape the hostname separately from the filesystem-safe filename.
json_host=$(printf '%s' "$host" | LC_ALL=C awk '
    BEGIN { for (i=1;i<32;i++) controls[sprintf("%c",i)]=sprintf("\\u%04x",i) }
    {
        if (NR>1) printf "\\n"
        for (i=1;i<=length($0);i++) {
            c=substr($0,i,1)
            if (c=="\\" || c=="\"") printf "\\%s",c
            else if (c in controls) printf "%s",controls[c]
            else printf "%s",c
        }
    }')
stamp=$(date '+%Y%m%d_%H%M%S')
created=$(date '+%Y-%m-%dT%H:%M:%S%z')
created="${created%??}:${created: -2}"
out="$SCRIPT_DIR/$RESULT_DIR_BASE/${stamp%_*}"
mkdir -p -- "$out"
# Reserve the report pair for this run even if the same platform runs concurrently.
for ((attempt=0; attempt<64; attempt++)); do
    printf -v suffix '%06d' "$(( (RANDOM * 32768 + RANDOM) % 1000000 ))"
    base="$out/${label}_WS_${platform}_all_results_${stamp}_${suffix}"
    lock="$CIIP_TMP_ROOT/${base##*/}.lock"
    if ! mkdir -- "$lock" 2>/dev/null; then
        [[ -e "$lock" ]] || exit 1
        continue
    fi
    if [[ ! -e "$base.txt" && ! -e "$base.json" ]]; then break; fi
    rmdir -- "$lock"
done
(( attempt < 64 )) || exit 1
trap 'rm -rf -- "$lock"; ciip_tmp_cleanup' EXIT
{
    printf '{"category":"WS","platform":"%s","runtime":"sh","total_items":%d,\n' "$platform" "${#items[@]}"
    printf '"good_items":%d,"vulnerable_items":%d,"manual_items":%d,"not_applicable_items":%d,"error_items":%d,\n' \
        "$good" "$vulnerable" "$manual" "$excluded" "$errors"
    printf '"timestamp":"%s","hostname":"%s",\n' "$created" "$json_host"
    if [[ -n "$CIIP_REPORT_INSTANCE" ]]; then printf '  "instance": "%s",\n' "$CIIP_REPORT_INSTANCE"; fi
    printf '  "items": [\n'
    cat "$workspace/items"
    printf '],\n"execution_errors":['
    cat "$workspace/errors"
    printf ']\n}\n'
} > "$lock/report.json"
ciip_report_batch_text 웹서버 "$platform" "${#items[@]}" "$workspace/blocks" "$workspace/verdicts" > "$lock/report.txt"
mv "$lock/report.txt" "$base.txt"
if ! mv "$lock/report.json" "$base.json"; then rm -f -- "$base.txt"; exit 1; fi
printf '%s.json\n' "$base"
(( errors == 0 ))
