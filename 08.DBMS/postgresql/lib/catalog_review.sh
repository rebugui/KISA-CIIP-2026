#!/bin/bash
# Target-scoped organizational evidence for checks with a live database client.
source "$SCRIPT_DIR/lib/dbms_review.sh" || return 1
umask 077
catalog_arguments=("$@")

dbms_process_view_restricted() {
    [[ "$OSTYPE" == linux* ]] && (( EUID != 0 )) && [[ -e /proc/self/status && ! -r /proc/1/status ]]
}

# Count top-level server processes only to learn whether another target exists.
# Prints a reason when a GOOD result must not be final.
dbms_other_processes() {
    local label="$1" pattern="$2" list count
    if dbms_process_view_restricted; then
        printf '다른 계정의 프로세스를 볼 수 없어 다른 %s의 존재 여부를 확인하지 못했습니다.' "$label"
        return 0
    fi
    list=$(command_exec LC_ALL=C UNIX95=1 ps -e -o pid= -o ppid= -o comm= 2>/dev/null) || return 1
    count=$(LC_ALL=C awk -v pattern="$pattern" '
        { name=$3; sub(/.*\//, "", name); if (name ~ pattern) parent[$1]=$2 }
        END { for (pid in parent) if (!(parent[pid] in parent)) found++; print found+0 }
    ' <<< "$list") || return 1
    if (( count > 1 )); then
        printf '점검하지 않은 다른 %s이(가) 실행 중입니다(%s개). 대상을 각각 지정해 확인하세요.' "$label" "$count"
    fi
}

dbms_target() {
    local hex
    DBMS_TARGET=$(catalog_endpoint) || return 1
    if [[ -z "$DBMS_TARGET" || "$DBMS_TARGET" == *[[:cntrl:]]* || ${#DBMS_TARGET} -gt 512 ]]; then
        echo 'DB 대상 주소 형식을 확인하세요.' >&2
        return 1
    fi
    hex=$(printf '%s' "$DBMS_TARGET" | od -An -v -tx1 | tr -d '[:space:]') || return 1
    RESULT_DIR_BASE=results/by-database
    while (( ${#hex} > 96 )); do
        RESULT_DIR_BASE+="/${hex:0:96}"
        hex=${hex:96}
    done
    RESULT_DIR_BASE+="/$hex"
}

# Live queries already use the configured endpoint and gather their own catalog.
dbms_ask_target() { :; }
dbms_auto_catalog() { :; }
dbms_requires_document() { return 0; }

dbms_input_guide() { catalog_approval_guide "$@"; }

catalog_approval_guide() {
    printf '승인 문서 첫 두 줄은 다음과 같습니다.\nCIIP:TARGET:%s:END\nCIIP:FIELD:%s:END\n' "$DBMS_TARGET" "$2"
    catalog_field_guide "$2"
}

dbms_extract() { catalog_approval_extract "$@"; }

catalog_approval_extract() {
    LC_ALL=C CIIP_DOC_TARGET="$DBMS_TARGET" CIIP_DOC_FIELD="$1" awk '
        { sub(/\r$/, "") }
        NR == 1 { if ($0 != "CIIP:TARGET:" ENVIRON["CIIP_DOC_TARGET"] ":END") exit 1; next }
        NR == 2 { if ($0 != "CIIP:FIELD:" ENVIRON["CIIP_DOC_FIELD"] ":END") exit 1; next }
        /^CIIP:(TARGET|FIELD):/ { exit 1 }
        { if ($0 ~ /[^[:space:]]/) payload=1; print }
        END { if (!payload) exit 1 }
    ' "$2"
}

dbms_record_approval() { catalog_approval_record "$@"; }

catalog_approval_record() {
    CIIP_CATALOG_APPROVAL_FIELDS="${CIIP_CATALOG_APPROVAL_FIELDS:+$CIIP_CATALOG_APPROVAL_FIELDS, }$1"
    export CIIP_CATALOG_APPROVAL_FIELDS
}

catalog_save_result() {
    local statement="" interrupted=0 gap=""
    local -a dbms_record=("$@")
    dbms_target || return 1
    if [[ "${CIIP_CATALOG_REVIEWED:-}" == 1 && "${CIIP_CATALOG_STATEMENT_FD:-}" == 3 ]]; then
        ciip_load_statement statement <&3 || return 1
        interrupted=${CIIP_CATALOG_STATEMENT_INTERRUPTED:-0}
    fi
    if [[ "$4" == MANUAL && -z "${CIIP_CATALOG_REVIEWED:-}" ]] && ! is_runall_mode; then
        local fields field scratch updated=0 status=0
        fields=$(dbms_fields "$1")
        if [[ -n "$fields" ]]; then
            scratch=$(mktemp -d) || return 1
            dbms_collect "$1" "$scratch" "$6" || status=$?
            if (( ! status )); then
                dbms_apply_input "$1" "$scratch"
                for field in $fields; do
                    [[ ! -f "$scratch/$field" ]] || updated=1
                done
                if [[ -s "$scratch/statement-$1" ]]; then
                    ciip_load_statement statement < "$scratch/statement-$1" || status=1
                fi
                if [[ -f "$scratch/interrupted-$1" ]]; then interrupted=1; fi
                if (( updated && ! status )); then
                    # Recheck in a child without putting large evidence strings in argv.
                    if [[ -f "$scratch/eof" ]]; then CIIP_INPUT_ENDED=1; fi
                    CIIP_CATALOG_STATEMENT_INTERRUPTED="$interrupted" \
                    CIIP_CATALOG_REVIEWED=1 CIIP_CATALOG_STATEMENT_FD=3 bash "$SCRIPT_DIR/${1//-/}_check.sh" ${catalog_arguments[@]+"${catalog_arguments[@]}"} \
                        3<<< "$statement" 4< <(printf '%s\n%s\0%s\0%s\0' "$CIIP_INPUT_ENDED" "$4" "$5" "$6") || status=$?
                fi
            fi
            rm -rf -- "$scratch"
            if (( updated || status )); then command_log_clear; exit "$status"; fi
        fi
    fi
    if [[ ( "$4" == GOOD || ( "$4" == N/A && ( "$1" == D-13 || "${DBMS_PRODUCT:-}:$1" == ORACLE:D-12 ) ) ) ]] && declare -F dbms_unchecked_targets >/dev/null; then
        # The first line goes to the summary; later "- " lines name the targets.
        gap=$(dbms_unchecked_targets "$1") || gap='점검하지 않은 다른 대상의 존재 여부를 확인하지 못했습니다.'
        if [[ -n "$gap" ]]; then
            set -- "$1" "$2" 수동진단 MANUAL "$5 ${gap%%$'\n'*}" "${6}${6:+$'\n'}- 확인하지 못한 범위: $gap" "${@:7}"
        fi
    fi
    if [[ "$4" != MANUAL || -n "${gap:-}" ]]; then
        set -- "${@:1:5}" "${6}${6:+$'\n'}- 접속 대상: $DBMS_TARGET" "${@:7}"
    fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -f "${CIIP_COMMAND_LOG:-}" ]]; then
        dbms_finish_log
        set -- "${@:1:6}" "" "${@:8}"
    fi
    if [[ -n "${CIIP_CATALOG_APPROVAL_FIELDS:-}" ]]; then
        set -- "${@:1:5}" "$6${6:+$'\n'}- 승인 문서 대조 대상: $DBMS_TARGET / 자료: $CIIP_CATALOG_APPROVAL_FIELDS" "${@:7}"
    fi
    local preview
    if (( CIIP_INPUT_ENDED )); then
        CIIP_SKIP_PREVIEW=1
    elif [[ "${CIIP_CATALOG_REVIEWED:-}" == 1 && "${CIIP_CATALOG_STATEMENT_FD:-}" == 3 ]] &&
         IFS= read -r preview <&4 &&
         { [[ "$preview" == 1 ]] || cmp -s - <(printf '%s\0' "$4" "$5" "$6") <&4; }; then
        CIIP_SKIP_PREVIEW=1
    fi
    save_dual_result "$@" "$statement" "$interrupted"
}
