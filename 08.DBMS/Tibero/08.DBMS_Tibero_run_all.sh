#!/bin/bash
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
platform=Tibero
items=(D-01 D-02 D-03 D-04 D-05 D-06 D-08 D-09 D-10 D-11 D-17 D-18 D-20 D-21 D-25 D-26)

# Successful inspections finish without signalling another process.
ciip_bounded_check() (
    local seconds="$1" child start
    shift
    if command -v timeout >/dev/null 2>&1; then
        timeout -s KILL "$seconds" "$@"
        return $?
    fi

    # This subshell owns one job, identified by Bash even without a tty.
    set -m
    "$@" &
    child=$!
    start=$SECONDS
    while kill -0 "$child" 2>/dev/null; do
        if (( SECONDS - start >= seconds )); then
            kill -KILL %+ 2>/dev/null || :
            wait "$child" 2>/dev/null || :
            return 137
        fi
        sleep 0.1 2>/dev/null || sleep 1
    done
    wait "$child"
)

source "$SCRIPT_DIR/lib/inspection_json.sh" || exit 1

workspace=$(mktemp -d)
trap 'rm -rf -- "$workspace"' EXIT
if [[ -n "${CIIP_RUN_ALL_ARGUMENTS:-}" ]] &&
    ! process_item_json arguments "$CIIP_RUN_ALL_ARGUMENTS" "$workspace" "${items[@]}"; then
    echo "Invalid CIIP_RUN_ALL_ARGUMENTS: use an object of item IDs to argument lists." >&2
    exit 1
fi

run_item() (
    local id="$1" script="${1//-/}_check.sh" arg
    local -a args=()
    if [[ -f "$workspace/$id" ]]; then
        while IFS= read -r -d '' arg; do args+=("$arg"); done < "$workspace/$id"
    fi
    cd "$SCRIPT_DIR" || exit 1
    ciip_bounded_check 30 env DBMS_RUNALL_MODE=1 bash -c '
        status_file=$1
        shift
        bash "$@"
        status=$?
        printf "%s\n" "$status" > "$status_file"
        exit "$status"
    ' bash "$workspace/child-status" "$script" ${args[@]+"${args[@]}"}
)

good=0 vulnerable=0 manual=0 excluded=0 errors=0
: > "$workspace/items"
: > "$workspace/errors"
: > "$workspace/summary"
for id in "${items[@]}"; do
    script="${id//-/}_check.sh"
    reason=""
    rm -f -- "$workspace/child-status"
    if [[ ! -f "$SCRIPT_DIR/$script" ]]; then
        reason="missing script"
    elif run_item "$id" > "$workspace/output" 2>/dev/null; then
        if process_item_json record "$workspace/output" "$workspace" "$id"; then
            IFS= read -r verdict < "$workspace/verdict"
            case "$verdict" in
                GOOD) good=$((good+1)) ;;
                VULNERABLE) vulnerable=$((vulnerable+1)) ;;
                MANUAL) manual=$((manual+1)) ;;
                N/A) excluded=$((excluded+1)) ;;
            esac
            if [[ -s "$workspace/items" ]]; then printf ',\n' >> "$workspace/items"; fi
            sed 's/^/    /' "$workspace/output" >> "$workspace/items"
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
        if [[ ! -e "$workspace/child-status" && ( "$status" == 137 || "$status" == 124 ) ]]; then
            reason="timed out"
        fi
    fi
    if [[ -n "$reason" ]]; then
        printf '%s ERROR %s\n' "$id" "$reason" >&2
        if (( errors )); then printf ',\n' >> "$workspace/errors"; fi
        printf '{"item_id":"%s","reason":"%s"}' "$id" "$reason" >> "$workspace/errors"
        printf '%s ERROR %s\n' "$id" "$reason" >> "$workspace/summary"
        errors=$((errors+1))
    fi
done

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

host=$(hostname 2>/dev/null || uname -n)
read -r stamp local_time offset fraction <<< "$(date '+%Y%m%d_%H%M%S %Y-%m-%dT%H:%M:%S %z %6N')"
created="${local_time}${offset:0:3}:${offset:3:2}"
report_dir="$SCRIPT_DIR/results/${stamp%_*}"
mkdir -p "$report_dir"
# Keep the six-digit filename suffix even when date lacks subsecond precision.
while :; do
    if [[ ! "$fraction" =~ ^[0-9]{6}$ ]]; then
        printf -v fraction '%06d' "$(( (RANDOM * 32768 + RANDOM) % 1000000 ))"
    fi
    marker="$report_dir/${host//[^A-Za-z0-9_.-]/_}_DBMS_${platform}_all_results_${stamp}_${fraction}"
    if (set -C; : > "$marker") 2>/dev/null; then
        if [[ ! -e "$marker.json" && ! -e "$marker.txt" ]]; then break; fi
        rm -f -- "$marker"
    elif [[ ! -e "$marker" ]]; then
        echo "Cannot create report in $report_dir" >&2
        exit 1
    fi
    fraction=""
done
base=$marker
trap 'rm -rf -- "$workspace"; rm -f -- "$marker" "$marker.text-tmp"' EXIT
{
    printf '{"category":"DBMS","platform":"%s","runtime":"sh","total_items":%d,\n' "$platform" "${#items[@]}"
    printf '"good_items":%d,"vulnerable_items":%d,"manual_items":%d,"not_applicable_items":%d,"error_items":%d,\n' "$good" "$vulnerable" "$manual" "$excluded" "$errors"
    printf '"timestamp":"%s","hostname":"%s",\n' "$created" "$(escape_json_string "$host")"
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
