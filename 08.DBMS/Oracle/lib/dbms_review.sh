#!/bin/bash
source "$SCRIPT_DIR/lib/results.sh" || return 1

dbms_target() {
    local target="${!DBMS_TARGET_VAR:-}"
    if [[ "$target" =~ $DBMS_TARGET_PATTERN && ${#target} -le 160 ]]; then
        DBMS_TARGET="$target"
        RESULT_DIR_BASE="results/by-database/$target"
    else
        DBMS_TARGET=""
    fi
}

dbms_ask_target() {
    local reply
    if [[ -z "$DBMS_TARGET" ]]; then
        printf 'DBA 자료를 입력할 대상 DB(%s)를 입력하세요. Enter 또는 EOF로 생략합니다.\n' "$DBMS_TARGET_VAR" >&2
        if IFS= read -r reply && [[ "$reply" =~ $DBMS_TARGET_PATTERN && ${#reply} -le 160 ]]; then
            printf -v "$DBMS_TARGET_VAR" '%s' "$reply"
            export "$DBMS_TARGET_VAR"
            dbms_target
        fi
    fi
}

dbms_input_var() {
    printf 'CIIP_%s_%s' "$DBMS_PRODUCT" "$1"
}

dbms_apply_input() {
    local field var
    for field in $(dbms_fields "$1"); do
        var=$(dbms_input_var "$field")
        if [[ -s "$2/$field" ]]; then
            if [[ "$field" == PASSWORD_POLICY_MAX_DAYS || "$field" == APPROVED_BUILD ||
                  "$field" == *_REVIEW || "$field" == PASSWORD_MAX_DAYS || "$field" == PASSWORD_MIN_LENGTH ||
                  "$field" == REQUIRED_LOG_STATEMENT || "$field" == AUDIT_TABLES ]]; then
                [[ "$(awk 'END {print NR}' "$2/$field")" == 1 ]] || continue
                IFS= read -r "$var" < "$2/$field" || continue
            else
                printf -v "$var" '%s' "$2/$field"
            fi
            export "$var"
            if declare -F dbms_record_approval >/dev/null; then dbms_record_approval "$field"; fi
        fi
    done
}

dbms_collect() {
    local id="$1" directory="$2" field var line bytes complete
    [[ -n "$DBMS_TARGET" ]] || return 0
    for field in $(dbms_fields "$id" "$directory" "${3:-}"); do
        var=$(dbms_input_var "$field")
        [[ -z "${!var:-}" && ! -f "$directory/$field" && ! -e "$directory/asked-$field" && ! -e "$directory/eof" ]] || continue
        : > "$directory/asked-$field"
        printf '[%s] %s 자료 %s\n' "$id" "$DBMS_TARGET" "$field" >&2
        dbms_input_guide "$id" "$field" >&2
        printf '%s\n' '첫 줄 Enter는 생략, 파일은 절대경로, 붙여넣기는 한 줄에 . 으로 마칩니다.' >&2
        if ! IFS= read -r line; then : > "$directory/eof"; return 0; fi
        [[ -n "$line" && "$line" != "." ]] || continue
        if [[ "$line" == /* ]]; then
            [[ -f "$line" && ! -L "$line" && -r "$line" ]] || continue
            (ulimit -f 16384; cp -P -- "$line" "$directory/input") 2>/dev/null || {
                rm -f -- "$directory/input"; continue
            }
            [[ -f "$directory/input" && ! -L "$directory/input" ]] || {
                rm -f -- "$directory/input"; continue
            }
        else
            if dbms_requires_document "$field"; then
                printf '%s\n' '기관 승인 및 검토 자료는 대상이 명시된 문서가 필요합니다.' >&2
                continue
            fi
            : > "$directory/input"
            complete=1; bytes=0
            while [[ "$line" != "." ]]; do
                bytes=$((bytes + ${#line} + 1))
                if (( bytes <= 8388608 )); then printf '%s\n' "$line" >> "$directory/input"; else complete=0; fi
                if ! IFS= read -r line; then : > "$directory/eof"; complete=0; break; fi
            done
            if (( ! complete )); then rm -f -- "$directory/input"; continue; fi
        fi
        if dbms_extract "$field" "$directory/input" > "$directory/payload"; then
            mv "$directory/payload" "$directory/$field"
        else
            printf '%s\n' '대상 또는 조회 결과가 일치하지 않아 해당 자료를 적용하지 않았습니다.' >&2
        fi
        rm -f -- "$directory/input" "$directory/payload"
    done
}

dbms_capture() { dbms_record=("$@"); }

dbms_run() (
    umask 077
    local -a dbms_record=()
    local scratch
    dbms_target
    dbms_check "$@"
    if ! is_runall_mode && [[ "${dbms_record[3]}" == MANUAL ]]; then
        dbms_ask_target
        scratch=$(mktemp -d) || return 1
        trap 'rm -rf -- "$scratch"' EXIT
        dbms_auto_catalog "$scratch" "$ITEM_ID"
        dbms_apply_input "$ITEM_ID" "$scratch"
        dbms_check "$@"
        if [[ "${dbms_record[3]}" == MANUAL ]]; then
            dbms_collect "$ITEM_ID" "$scratch"
            dbms_apply_input "$ITEM_ID" "$scratch"
            dbms_check "$@"
        fi
    fi
    if [[ "${dbms_record[3]}" == MANUAL ]]; then
        dbms_record[4]+=" 후속 인터뷰에서 대상 DB의 조회 결과와 기관 기록을 대조하세요."
    fi
    # Only a named DB can share a history with an earlier inspection on this host.
    if [[ -z "$DBMS_TARGET" ]]; then previous_inspection() { return 0; }; fi
    save_dual_result "${dbms_record[@]}"
    verify_result_saved "$ITEM_ID"
)
