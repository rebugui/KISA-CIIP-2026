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
    count=$(LC_ALL=C awk '
        { name=$3; sub(/.*\//, "", name); if (name ~ pattern) parent[$1]=$2 }
        END { for (pid in parent) if (!(parent[pid] in parent)) found++; print found+0 }
    ' pattern="$pattern" - <<< "$list") || return 1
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
    if [[ "$1" == D-07 && "${catalog_local_processes:-0}" == 1 ]]; then
        set -- "${@:1:5}" "${6}${6:+$'\n'}- 점검 범위: 로컬에서 확인 가능한 전체 DB 서비스 프로세스 (포트 미지정)" "${@:7}"
    elif [[ "$4" != MANUAL || -n "${gap:-}" ]]; then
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
    # 모든 판정과 재점검이 끝난 뒤 별도 셸에서 참고 자료만 수집한다.
    if declare -F dbms_report_reference >/dev/null; then
        local ciip_reference_text
        if ciip_reference_begin; then
            if ! ciip_reference_text=$(dbms_collect_references "$1" "$6" 2>/dev/null); then
                ciip_reference_text="- 참고 자료: 확인 불가 (조회 실패)"
            fi
            ciip_reference_end
        else
            ciip_reference_text="- 참고 자료: 확인 불가 (임시 저장 실패)"
        fi
        if [[ -n "$ciip_reference_text" ]]; then
            set -- "${@:1:5}" "$6${6:+$'\n'}$ciip_reference_text" "${@:7}"
        fi
    fi
    save_dual_result "$@" "$statement" "$interrupted"
}

# 별도 조회 결과만 표시한다. 기존 판정 집계나 다른 클라이언트 메시지는 값으로 해석하지 않는다.
dbms_reference_track() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return
    case "${DBMS_PRODUCT:-}/${ITEM_ID:-}" in
        MYSQL/D-0[26]|POSTGRES/D-0[46]|POSTGRES/D-11|POSTGRES/D-2[56]|ORACLE/D-0[468]|ORACLE/D-1[279]|ORACLE/D-2[156]) return 0 ;;
        MSSQL/D-0[1235689]|MSSQL/D-1[1368]|MSSQL/D-2[34]) return 0 ;;
        MYSQL/D-0[1348]|MYSQL/D-1[01]|MYSQL/D-2[16]|POSTGRES/D-0[128]|POSTGRES/D-10|POSTGRES/D-20|MSSQL/D-2[15]|ORACLE/D-0[12359]) return 0 ;;
        *) false ;;
    esac
}

# 오류 원문은 저장하지 않는다. 열·테이블 부재만 구버전 대체 조회 대상이다.
dbms_reference_connection() {
    local ref_proof=blocked ref_diag="$2"
    if [[ "$1" == 0 ]]; then
        ref_proof=connected
    else
        case "$DBMS_PRODUCT:$ref_diag" in
            MYSQL:"ERROR 1045 "*|MYSQL:"ERROR 200"[236]*|POSTGRES:*FATAL:*|POSTGRES:*"connection refused"*|\
            MSSQL:*"Login failed"*|MSSQL:*"Login timeout"*|ORACLE:ORA-01017:*|ORACLE:ORA-12*) ref_proof=login ;;
            MYSQL:"ERROR 1054 "*|MYSQL:"ERROR 1146 "*)
                if [[ "$ref_diag" != *$'\n'* ]]; then ref_proof=missing; fi ;;
            POSTGRES:ERROR:*)
                if [[ "$ref_diag" =~ ^ERROR:[[:space:]]+(column|relation)[[:space:]].*does[[:space:]]not[[:space:]]exist &&
                      "$ref_diag" != *$'\nERROR:'* && "$ref_diag" != *"connection "* ]]; then ref_proof=missing
                else ref_proof=query; fi ;;
            MYSQL:"ERROR 1"*|MSSQL:"Msg "*|ORACLE:ORA-009*|ORACLE:ORA-01031:*) ref_proof=query ;;
        esac
    fi
    if [[ ! -L "$CIIP_COMMAND_LOG.connection" ]]; then
        printf '%s\n' "$ref_proof" >> "$CIIP_COMMAND_LOG.connection" 2>/dev/null || :
    fi
}

dbms_reference_state() {
    local ref_file="$1.connection" ref_entry ref_state=""
    [[ -f "$ref_file" && ! -L "$ref_file" ]] || { echo blocked; return; }
    while IFS= read -r ref_entry; do
        case "$ref_entry" in
            connected) ref_state=${ref_state:-connected} ;;
            missing) ref_state=missing ;;
            query|login) ref_state=$ref_entry; break ;;
            *) ref_state=blocked; break ;;
        esac
    done < "$ref_file" || ref_state=blocked
    printf '%s\n' "${ref_state:-blocked}"
}

# 승인 목록과 DBA의 집계 자료를 구분한다.
dbms_reference_submitted() {
    local ref_main="$1" ref_catalog="CIIP_${DBMS_PRODUCT}_CATALOG_${ITEM_ID//-/}"
    case "$DBMS_PRODUCT" in
        POSTGRES) pg_has_submission ;;
        MSSQL) [[ -s "$ref_main.submissions" ]] ;;
        ORACLE) oracle_reference_submitted ;;
        MYSQL) if [[ "$ITEM_ID" == D-0[26] ]]; then ref_catalog=CIIP_MYSQL_CATALOG_ACCOUNTS; fi
            [[ -n "${!ref_catalog:-}" && -s "$ref_main.submissions" ]] &&
            grep -Fqx "제출 자료: ${!ref_catalog}" "$ref_main.submissions" ;;
        *) false ;;
    esac
}

dbms_reference_rows() {
    ref_labels[ref_count]="$1"
    ref_queries[ref_count]="$2"
    ref_alternates[ref_count]="${mysql_ref_legacy:-}"
    ref_count=$((ref_count + 1))
}

dbms_reference_help() {
    local ref_help
    case "$DBMS_PRODUCT:$ITEM_ID" in
        POSTGRES:D-20) ref_help="선택 DB에서 pg_class·pg_proc·pg_namespace를 pg_roles와 대조해 미승인 소유자의 스키마·객체명·relkind와 루틴·스키마 소유자를 확인" ;;
        POSTGRES:D-01) ref_help="SELECT rolcanlogin FROM pg_roles WHERE rolname='postgres';" ;;
        POSTGRES:D-02) ref_help="SELECT rolname, rolcanlogin FROM pg_roles;" ;;
        POSTGRES:D-08) ref_help="SHOW password_encryption;" ;;
        POSTGRES:D-10) ref_help="SHOW listen_addresses; SHOW hba_file; 서버에서 include 순서대로 host 규칙의 DB·역할·주소·인증 방식만 확인" ;;
        MYSQL:D-03) ref_help="validate_password 설정과 mysql.user의 변경일·만료·무제한 예외만 확인" ;;
        MYSQL:D-11) ref_help="mysql.user, mysql.db, mysql.tables_priv에서 시스템 테이블 직접 부여 확인" ;;
        MYSQL:D-26) ref_help="information_schema.PLUGINS에서 감사 플러그인 상태 및 서버 로그 파일 경로 확인" ;;
        MYSQL:*) ref_help="mysql.user에서 ${ref_labels[0]} 확인" ;;
        ORACLE:*) ref_help="DBA_USERS와 DBA_PROFILES에서 ${ref_labels[*]} 확인" ;;
        MSSQL:D-21) ref_help="sys.databases와 각 DB의 sys.database_permissions에서 state='W' 부여 확인" ;;
        MSSQL:D-25) ref_help="SERVERPROPERTY의 ProductUpdateLevel·ProductUpdateReference 확인" ;;
        *) ref_help="대상 DB의 ${ref_labels[*]} 확인" ;;
    esac
    printf -- '- 참고 DBA 확인: %s\n' "$ref_help"
}

# 제출용 SQL과 분리된 참고 조회만 한 세션에 묶고 결과에 출처 번호를 붙인다.
dbms_collect_references() {
    local ref_count=0 ref_main="${CIIP_REFERENCE_MAIN:-${CIIP_COMMAND_LOG:-}}"
    local ref_state ref_sql="" ref_alt="" ref_part ref_i ref_data="" ref_line ref_safe ref_tag
    local ref_reason="" ref_used_alt=0 ref_missing=0 ref_seen=0
    local -a ref_labels=() ref_queries=() ref_alternates=() ref_values=()
    dbms_report_reference "$@" || return
    local extra_first="$ref_count" extra_grants=0
    local -a extra_total=()
    if declare -F dbms_extra_notes >/dev/null; then dbms_extra_notes "$@"; fi
    if (( ! ref_count )); then
        # 접속 단계에서 끝나 대상 행을 만들지 못한 D-20·D-03도 안내한다.
        dbms_reference_track && [[ -s "$ref_main.connection" ]] || return 0
        ref_state=$(dbms_reference_state "$ref_main")
        case "$ref_state" in
            connected) return 0 ;;
            login) ref_reason="접속 실패" ;;
            query|missing) ref_reason="조회 실패" ;;
            *) ref_reason="접속 또는 조회 결과 미확인" ;;
        esac
        ref_labels[0]="계정별 프로파일·암호 정책"
        printf -- '- 참고 자료: 확인 불가 (%s)\n' "$ref_reason"
        dbms_reference_help
        return
    fi
    ref_state=$(dbms_reference_state "$ref_main")
    if dbms_reference_submitted "$ref_main"; then
        ref_state=submitted
    elif [[ "$DBMS_PRODUCT" == ORACLE && -n "${CIIP_ORACLE_REPORT_DIR+x}" ]]; then
        if ! oracle_reference_batch_ready; then
            ref_state=blocked
        elif [[ ! -e "$ref_main.connection" && ! -L "$ref_main.connection" ]]; then
            ref_state=connected
        fi
    fi
    for ((ref_i=0; ref_i<ref_count; ref_i++)); do
        ref_part=${ref_queries[ref_i]}
        if [[ "$DBMS_PRODUCT:$1:$ref_i" == POSTGRES:D-10:0 ]]; then ref_alternates[0]=$ref_part; fi
        if (( ref_count > 1 )); then
            ref_tag="CIIP:REF:$ref_i:"
            ref_part=${ref_part//CIIP:REF:/$ref_tag}
            ref_alternates[ref_i]=${ref_alternates[ref_i]//CIIP:REF:/$ref_tag}
        fi
        if [[ "$DBMS_PRODUCT" == POSTGRES && "$ref_count" -gt 1 ]]; then
            ref_sql+="${ref_sql:+ UNION ALL }($ref_part)"
        else
            ref_sql+="${ref_sql:+$';\n'}$ref_part"
        fi
        if [[ -n "${ref_alternates[ref_i]}" ]]; then
            ref_alt+="${ref_alt:+$';\n'}${ref_alternates[ref_i]}"
        fi
    done
    if [[ "$ref_state" == connected ]]; then
        if ! ref_data=$(dbms_reference_fetch "$ref_sql" </dev/null); then
            ref_state=$(dbms_reference_state "$CIIP_COMMAND_LOG")
            if [[ "$ref_state" == connected ]]; then ref_state=query; fi
        fi
    fi
    if [[ "$ref_state" == missing && -n "$ref_alt" ]]; then
        ref_used_alt=1
        if ref_data=$(dbms_reference_fetch "$ref_alt" </dev/null); then ref_state=connected
        else
            ref_state=$(dbms_reference_state "$CIIP_COMMAND_LOG")
            if [[ "$ref_state" == connected ]]; then ref_state=query; fi
        fi
    fi
    case "$ref_state" in
        connected) ;;
        submitted) ref_reason="제출 자료에 없음" ;;
        login) ref_reason="접속 실패" ;;
        query|missing) ref_reason="조회 실패" ;;
        *) ref_reason="접속 또는 조회 결과 미확인" ;;
    esac
    if [[ -n "$ref_reason" ]]; then
        if (( extra_first )); then
            printf -- '- 참고 %s: 확인 불가 (%s)\n' "${ref_labels[*]:0:extra_first}" "$ref_reason"
        fi
        for ((ref_i=extra_first; ref_i<ref_count; ref_i++)); do
            printf -- '- 참고 %s: 확인 불가 (%s)\n' "${ref_labels[ref_i]}" "$ref_reason"
        done
        dbms_reference_help
        return
    fi
    while IFS= read -r ref_line; do
        [[ "$ref_line" == CIIP:REF:?* ]] || continue
        ref_line=${ref_line#CIIP:REF:}
        ref_i=0
        if (( ref_count > 1 )) && [[ "$ref_line" == [0-9]:?* ]]; then
            ref_i=${ref_line%%:*}
            (( ref_i < ref_count )) || continue
            ref_line=${ref_line#*:}
        elif (( ref_count > 1 && extra_first != 1 )); then
            continue
        fi
        ciip_display_name ref_safe "$ref_line"
        if [[ "$DBMS_PRODUCT:$1" == MSSQL:D-21 && "$ref_line" == "GRANTS / "* ]]; then
            extra_grants=$((extra_grants + 1))
            if (( extra_grants <= 20 )); then printf -- '- 참고 DB별 권한: %s\n' "$ref_safe"; fi
            ref_seen=1
            continue
        fi
        if (( ref_i >= extra_first )); then
            extra_total[ref_i]=$((${extra_total[ref_i]:-0} + 1))
            if declare -F dbms_extra_row >/dev/null; then dbms_extra_row "${ref_labels[ref_i]}" "$ref_line"; fi
            if (( extra_total[ref_i] > 20 )); then continue; fi
        fi
        ref_values[ref_i]+="- 참고 ${ref_labels[ref_i]}: $ref_safe"$'\n'
        ref_seen=1
    done <<< "$ref_data"
    if (( extra_grants > 20 )); then printf -- '- 참고 DB별 권한: 총 %s건 (앞 20건 표시, 나머지 생략)\n' "$extra_grants"; fi
    for ((ref_i=0; ref_i<ref_count; ref_i++)); do
        if (( ref_used_alt )) && [[ -z "${ref_alternates[ref_i]}" ]]; then
            printf -- '- 참고 %s: 확인 불가 (구버전)\n' "${ref_labels[ref_i]}"
            ref_missing=1
        elif [[ -n "${ref_values[ref_i]:-}" ]]; then
            printf '%s' "${ref_values[ref_i]}"
            if (( ${extra_total[ref_i]:-0} > 20 )); then
                printf -- '- 참고 %s: 총 %s건 (앞 20건 표시, 나머지 생략)\n' "${ref_labels[ref_i]}" "${extra_total[ref_i]}"
            fi
        elif [[ -n "$ref_data" && "$ref_seen" == 0 ]]; then
            printf -- '- 참고 %s: 확인 불가 (응답 형식)\n' "${ref_labels[ref_i]}"
        else
            printf -- '- 참고 %s: 없음\n' "${ref_labels[ref_i]}"
        fi
    done
    if (( ref_missing )); then dbms_reference_help; fi
}
