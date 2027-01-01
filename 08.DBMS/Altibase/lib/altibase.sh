#!/bin/bash
# Altibase 점검에서만 쓰는 증적 수집, 입력 및 재평가.
source "$SCRIPT_DIR/lib/results.sh" || return 1
source "$SCRIPT_DIR/lib/inventory_display.sh" || return 1
unset CIIP_SKIP_PREVIEW CIIP_INPUT_ENDED
CIIP_INPUT_ENDED=0

altibase_target() {
    if [[ -n "${CIIP_ALTIBASE_TARGET:-}" ]]; then
        [[ "$CIIP_ALTIBASE_TARGET" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$ ]] || {
            printf '%s\n' 'CIIP_ALTIBASE_TARGET에 조회할 데이터베이스 이름을 입력하세요.' >&2
            return 1
        }
        local port="${CIIP_ALTIBASE_PORT:-20300}"
        [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
        RESULT_DIR_BASE="results/by-database/${CIIP_ALTIBASE_TARGET}-$port"
    fi
}

altibase_ask_target() {
    local reply
    if [[ -z "${CIIP_ALTIBASE_TARGET:-}" ]]; then
        printf '%s\n' 'DBA 증적을 입력하려면 로컬 대상 DB의 이름(DB_NAME)을 입력하세요. Enter 또는 EOF로 자료 입력을 생략합니다.' >&2 || :
        if ! ciip_read_input_line reply; then
            CIIP_INPUT_ENDED=1
        elif [[ -n "$reply" ]]; then
            if [[ "$reply" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$ ]]; then
                export CIIP_ALTIBASE_TARGET="$reply"
                altibase_target
            else
                printf '%s\n' '대상명을 확인하지 못해 DBA 자료 수집을 생략합니다.' >&2
            fi
        fi
    fi
}

altibase_fields() {
    case "$1" in
        D-01) echo DEFAULT_ACCOUNT_EVIDENCE ;;
        D-02) echo ACCOUNT_EVIDENCE APPROVED_ACCOUNTS ;;
        D-03) echo PASSWORD_POLICY_EVIDENCE PASSWORD_POLICY_MAX_DAYS PASSWORD_POLICY_APPROVED_FUNCTIONS ;;
        D-04) echo GRANT_EVIDENCE APPROVED_GRANTS ;;
        D-05) echo PASSWORD_REUSE_EVIDENCE ;;
        D-06) echo ACCOUNT_EVIDENCE ACCOUNT_USAGE_EVIDENCE ;;
        D-09) echo LOGIN_LIMIT_EVIDENCE ;;
        D-11) echo SYSTEM_TABLE_ACCESS_EVIDENCE SYSTEM_TABLE_APPROVED_ADMINS ;;
        D-17) echo AUDIT_ACCESS_EVIDENCE AUDIT_APPROVED_ADMINS ;;
        D-18) echo PUBLIC_GRANT_EVIDENCE ;;
        D-20) echo OBJECT_OWNER_EVIDENCE APPROVED_OBJECT_OWNERS ;;
        D-21) echo GRANT_OPTION_EVIDENCE GRANT_OPTION_APPROVED_ADMINS ;;
        D-25) echo RUNNING_BUILD_EVIDENCE ;;
        D-26) echo AUDIT_POLICY_EVIDENCE ;;
    esac
}

altibase_scope_query() {
    cat <<'SQL'
SELECT 'CIIP:TARGET:' || HOST_NAME() || ':' || TRIM(p.VALUE1) || ':' || TRIM(d.DB_NAME) || ':END'
FROM V$DATABASE d, V$PROPERTY p WHERE p.NAME = 'PORT_NO';
SQL
}

altibase_scope_marker() {
    printf 'CIIP:TARGET:%s:%s:%s:END' "$(get_hostname)" "${CIIP_ALTIBASE_PORT:-20300}" "$CIIP_ALTIBASE_TARGET"
}

altibase_extract_scoped() {
    CIIP_MARKER="$(altibase_scope_marker)" LC_ALL=C awk '
        BEGIN { marker=ENVIRON["CIIP_MARKER"] }
        { sub(/\r$/, ""); line=$0; sub(/^[[:blank:]]+/, "", line); sub(/[[:blank:]]+$/, "", line) }
        {
            # iSQL exports can carry a UTF-8 BOM. Inspect every marker even after file concatenation.
            boms=0
            while (sub(/^\357\273\277[[:blank:]]*/, "", line)) boms++
            if (line ~ /^CIIP:TARGET:/ && boms && (NR != 1 || boms != 1)) bad=1
        }
        line ~ /^\[ERR-/ { bad=1 }
        line ~ /^CIIP:TARGET:/ { seen++; if (line != marker) bad=1; next }
        { print }
        END { if (seen != 1 || bad) exit 1 }
    ' < "$1"
}

# Validate existing exports too, including files supplied through the older per-field interface.
altibase_import() {
    local directory="$1" id field var path
    shift
    [[ -n "${CIIP_ALTIBASE_TARGET:-}" ]] || return 0
    for id in "$@"; do
        for field in $(altibase_fields "$id"); do
            var="CIIP_ALTIBASE_$field"
            path="${!var:-}"
            [[ -n "$path" ]] || continue
            unset "$var"
            # A forwarded copy already carries where the collector got it.
            if [[ ! -f "${path%/*}/source-$field" ]]; then
                dbms_note_source "$directory/source-$field" "DBA 제출 자료 읽기: $path"
            fi
            if [[ -f "$path" && ! -L "$path" && -r "$path" ]] &&
               (ulimit -f 16384; cp -P -- "$path" "$directory/source") 2>/dev/null &&
               [[ -f "$directory/source" && ! -L "$directory/source" ]] &&
               altibase_extract_scoped "$directory/source" > "$directory/payload"; then
                mv "$directory/payload" "$directory/$field"
            else
                : > "$directory/rejected-$id"
                : > "$directory/rejected-$field"
            fi
            rm -f -- "$directory/source" "$directory/payload"
        done
    done
}

# What the collecting process ran or read for a field; item processes replay it.
dbms_note_source() { printf '%s' "$2" | tr '\r\n\t' '   ' > "$1"; }

dbms_submission() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    printf '제출 자료: %s\n' "$1" >> "$CIIP_COMMAND_LOG.submissions" || true
}

# Keep the material used for the result as it was read, once per field.
dbms_used_material() {
    local header="제출·입력 자료 원문 [$1]"
    [[ -n "${CIIP_COMMAND_LOG:-}" && -n "$2" ]] || return 0
    if grep -Fqx -- "$header" "$CIIP_COMMAND_LOG.material" 2>/dev/null; then return 0; fi
    # A file is shown once, under the first name it was recorded with.
    if [[ -f "$2" ]]; then
        if grep -Fqx -- "$2" "$CIIP_COMMAND_LOG.material.files" 2>/dev/null; then return 0; fi
        printf '%s\n' "$2" 2>/dev/null >> "$CIIP_COMMAND_LOG.material.files" || true
    fi
    {
        printf '%s\n' "$header"
        if [[ -f "$2" ]]; then
            if [[ -r "$2" ]] && (( $(wc -c < "$2") <= 8388608 )); then
                LC_ALL=C tr -d '\000' < "$2"
                [[ -z "$(tail -c 1 "$2" | tr '\000' '\n')" ]] || printf '\n'
            else
                printf '%s\n' '(파일을 읽을 수 없거나 8MB를 넘음)'
            fi
        else
            printf '%s\n' "$2"
        fi
        printf '\n'
    } 2>/dev/null >> "$CIIP_COMMAND_LOG.material" || true
}

# The submitted file a parsed copy came from. The copy may lack the target line.
dbms_material_source() {
    local line sum
    if [[ -f "$1" && -s "$CIIP_COMMAND_LOG.submissions" ]]; then
        sum=$(LC_ALL=C sed '/CIIP:TARGET:/d' "$1" 2>/dev/null | cksum) || sum=""
        while IFS= read -r line; do
            line="${line#제출 자료: }"
            [[ -n "$sum" && -f "$line" && -r "$line" ]] || continue
            if [[ "$(LC_ALL=C sed '/CIIP:TARGET:/d' "$line" 2>/dev/null | cksum)" == "$sum" ]]; then
                printf '%s' "$line"
                return 0
            fi
        done < "$CIIP_COMMAND_LOG.submissions"
    fi
    printf '%s' "$1"
}

altibase_finish_log() {
    local field var line reason="DB 조회나 수집 명령을 실행하지 않음"
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    while IFS= read -r line; do
        case "$line" in
            'DBA 제출 자료 읽기: '*) dbms_submission "${line#*: }" ;;
            'DBA 조회 결과 붙여넣기 입력 읽기') dbms_submission 'DBA 조회 결과 붙여넣기' ;;
        esac
    done <<< "${CIIP_RUNNER_SOURCE:-}"
    if [[ -s "$CIIP_COMMAND_LOG.reason" ]]; then
        reason=$(cat -- "$CIIP_COMMAND_LOG.reason")
    else
        command_none "$reason"
    fi
    for field in $(altibase_fields "${ITEM_ID:-}"); do
        var="CIIP_ALTIBASE_$field"
        dbms_used_material "$field" "$(dbms_material_source "${!var:-}")"
    done
    # Also show a submitted file that was refused or belongs to no input field.
    # D-10 shows the submitted files itself.
    if [[ -s "$CIIP_COMMAND_LOG.submissions" && "${ITEM_ID:-}" != D-10 ]]; then
        while IFS= read -r line; do
            line="${line#제출 자료: }"
            [[ ! -f "$line" ]] || dbms_used_material "$line" "$line"
        done < "$CIIP_COMMAND_LOG.submissions"
    fi
    [[ -s "$CIIP_COMMAND_LOG.submissions" || -s "$CIIP_COMMAND_LOG.material" ]] || return 0
    if [[ ! -s "$CIIP_COMMAND_LOG" ]]; then
        printf '실행 없음: %s\n' "$reason" >> "$CIIP_COMMAND_LOG"
        printf '(실행한 명령 없음: %s)\n\n' "$reason" >> "$CIIP_COMMAND_LOG.text"
    fi
    : >> "$CIIP_COMMAND_LOG.raw"
    if [[ -s "$CIIP_COMMAND_LOG.submissions" ]]; then
        awk '!seen[$0]++' "$CIIP_COMMAND_LOG.submissions" >> "$CIIP_COMMAND_LOG.text"
    fi
    if [[ -s "$CIIP_COMMAND_LOG.material" ]]; then cat -- "$CIIP_COMMAND_LOG.material" 2>/dev/null >> "$CIIP_COMMAND_LOG.text" || true; fi
}

altibase_apply_input() {
    local field var
    # 도구가 직접 조회한 자료만 승인 목록 없이 양호를 낼 수 있다 (D-04, D-20, D-21).
    export CIIP_ALTIBASE_LIVE=""
    if [[ ( "$1" == D-04 && -f "$2/live-GRANT_EVIDENCE" ) ||
          ( "$1" == D-20 && -f "$2/live-OBJECT_OWNER_EVIDENCE" ) ||
          ( "$1" == D-21 && -f "$2/live-GRANT_OPTION_EVIDENCE" ) ]]; then CIIP_ALTIBASE_LIVE=1; fi
    # 지정한 승인 목록을 읽지 못한 것은 목록이 없는 것과 다르다.
    if [[ ( "$1" == D-04 && -f "$2/rejected-APPROVED_GRANTS" ) ||
          ( "$1" == D-20 && -f "$2/rejected-APPROVED_OBJECT_OWNERS" ) ]]; then CIIP_ALTIBASE_LIVE=0; fi
    export CIIP_ALTIBASE_NAMES=""
    if [[ "${3:-}" == forward ]]; then export CIIP_ALTIBASE_UNUSABLE_FIELDS=""; fi
    for field in $(altibase_fields "$1"); do
        var="CIIP_ALTIBASE_$field"
        # 일괄 실행에서 전달하지 못한 자료의 이름만 현황용으로 보존한다.
        if [[ "${3:-}" == forward && ! -f "$2/$field" &&
              ( -f "$2/rejected-$field" || -s "$2/source-$field" ) ]]; then
            CIIP_ALTIBASE_UNUSABLE_FIELDS+=" $field"
        fi
        # Set only for rows this tool queried. A missing file means the names query failed.
        if [[ -f "$2/live-$field" ]]; then CIIP_ALTIBASE_NAMES="$2/names-$field"; fi
        if [[ "${3:-}" == forward && -f "$2/planned-$field" ]]; then
            export CIIP_ALTIBASE_SESSION_LOG="$2/session.log"
            if [[ -s "$2/session-$field.log.text" ]]; then
                export CIIP_ALTIBASE_SESSION_LOG="$2/session-$field.log"
            fi
        fi
        if [[ -f "$2/source-$field" ]]; then
            CIIP_RUNNER_SOURCE="${CIIP_RUNNER_SOURCE:+$CIIP_RUNNER_SOURCE$'\n'}$(cat "$2/source-$field")"
            export CIIP_RUNNER_SOURCE
        fi
        if [[ -f "$2/$field" ]]; then
            if [[ "${3:-}" == forward ]]; then
                { altibase_scope_marker; printf '\n'; cat "$2/$field"; } > "$2/forward-$field"
                printf -v "$var" '%s' "$2/forward-$field"
            else
                printf -v "$var" '%s' "$2/$field"
            fi
            if [[ "$field" == PASSWORD_POLICY_MAX_DAYS && "${3:-}" != forward ]]; then
                if [[ "$(awk 'END { print NR }' "$2/$field")" != 1 ]]; then unset "$var"; continue; fi
                IFS= read -r "$var" < "$2/$field" || return 1
            fi
            export "$var"
        fi
    done
}

# The catalog check and the DBA scope marker must come from the same local instance.
altibase_collect() {
    local id="$1" directory="$2" field var line valid query_script accepts_statement shown=0
    [[ -n "${CIIP_ALTIBASE_TARGET:-}" ]] || return 0
    for field in $(altibase_fields "$id"); do
        var="CIIP_ALTIBASE_$field"
        [[ ! -e "$directory/asked-$field" && ! -e "$directory/eof" ]] || continue
        # The live D-26 row covers only the storage state, so the policy evidence is still requested.
        if [[ "$id" != D-26 || ! -e "$directory/live-$field" ]]; then
            [[ -z "${!var:-}" && ! -e "$directory/$field" ]] || continue
        fi
        : > "$directory/asked-$field"
        if (( ! shown )); then
            shown=1
            altibase_preview "$id" "$directory"
        fi
        printf '[%s] 대상 DB %s, 자료 %s\n' "$id" "$CIIP_ALTIBASE_TARGET" "$field" >&2 || :
        query_script="$SCRIPT_DIR/${id//-/}_check.sh"
        if [[ ! -f "$directory/query-$id" ]] &&
           [[ "$id" != D-17 ]] && [[ "$id" != D-07 ]] && [[ "$id" != D-10 ]]; then
            printf '%s\n' '승인된 로컬 DB의 같은 세션에서 대상명과 항목을 조회하세요.' >&2 || :
            altibase_scope_query >&2 || :
            bash "$query_script" --print-sql >&2 || :
            : > "$directory/query-$id"
        fi
        accepts_statement=0
        case "$field" in
            APPROVED_*|*_APPROVED_*|ACCOUNT_USAGE_EVIDENCE|PASSWORD_POLICY_MAX_DAYS|DEFAULT_ACCOUNT_EVIDENCE|SYSTEM_TABLE_ACCESS_EVIDENCE|AUDIT_ACCESS_EVIDENCE|AUDIT_POLICY_EVIDENCE)
                accepts_statement=1
                printf '%s\n' '검토한 승인 문서·기록을 같은 DB의 자료와 대조한 증적 파일의 절대경로를 입력하세요. 담당자 설명만 있으면 진술을 입력한 뒤 한 줄에 . 을 쓰세요. Enter는 생략합니다.' >&2 || :
                ;;
            *)
                printf '%s\n' '첫 조회의 대상 행과 두 번째 조회의 전체 결과를 붙여 넣으세요. 비밀번호는 입력하지 마세요.' >&2 || :
                ;;
        esac
        printf '%s\n' '첫 줄 Enter는 생략, 붙여넣기 종료는 한 줄에 . 입니다. 파일은 첫 줄에 절대경로를 입력하세요.' >&2 || :
        if ! ciip_read_input_line line; then
            : > "$directory/eof"
            # Only free text can be retained without a completed input line.
            [[ "$accepts_statement" == 1 && -n "$line" && "$line" != /* ]] || return 0
        fi
        [[ -n "$line" && "$line" != "." ]] || continue
        case "$line" in
            /*)
                if [[ ! -f "$line" || -L "$line" || ! -r "$line" ]]; then continue; fi
                # cp -P preserves a raced symlink, which is rejected before parsing.
                dbms_note_source "$directory/source-$field" "DBA 제출 자료 읽기: $line"
                (ulimit -f 16384; cp -P -- "$line" "$directory/input") 2>/dev/null || {
                    rm -f -- "$directory/input"; continue
                }
                [[ -f "$directory/input" && ! -L "$directory/input" ]] || {
                    rm -f -- "$directory/input"; continue
                }
                ;;
            *)
                if (( accepts_statement )); then
                    printf '[%s] %s\n' "$field" "$line" >> "$directory/statement-$id"
                    while ciip_read_input_line line || [[ -n "$line" ]]; do
                        [[ "$line" == "." ]] && break
                        printf '%s\n' "$line" >> "$directory/statement-$id"
                    done
                    if [[ "$line" != "." ]]; then
                        : > "$directory/eof"
                        : > "$directory/interrupted-$id"
                    fi
                    printf '%s\n' '입력한 설명은 담당자 진술로 기록합니다. 승인 여부는 원본 자료로 확인해야 합니다.' >&2 || :
                    continue
                fi
                dbms_note_source "$directory/source-$field" "DBA 조회 결과 붙여넣기 입력 읽기"
                : > "$directory/input"
                valid=1
                local bytes=0
                while [[ "$line" != "." ]]; do
                    bytes=$((bytes + ${#line} + 1))
                    if (( bytes <= 8388608 )); then printf '%s\n' "$line" >> "$directory/input"; else valid=0; fi
                    if ! ciip_read_input_line line; then : > "$directory/eof"; valid=0; break; fi
                done
                if (( ! valid )); then rm -f -- "$directory/input"; continue; fi
                ;;
        esac
        # Require exactly one matching source marker; remove it before older field parsers.
        if altibase_extract_scoped "$directory/input" > "$directory/payload"; then
            mv "$directory/payload" "$directory/$field"
            rm -f -- "$directory/live-$field"
        else
            printf '%s\n' '대상 DB를 증적으로 확인하지 못해 이 자료를 적용하지 않았습니다.' >&2 || :
        fi
        rm -f -- "$directory/input" "$directory/payload"
    done
}

# 구간이 모두 한 번씩 순서대로 나타날 때에만 항목별로 표시한다.
altibase_split_session() {
    local directory="$1" sequence="$2" sql="$3" output="$4"
    CIIP_IDS="$sequence" CIIP_DIR="$directory" LC_ALL=C awk '
        BEGIN { dir=ENVIRON["CIIP_DIR"]; n=split(ENVIRON["CIIP_IDS"], id, " ") }
        FNR==1 {
            if (NR!=1 && (active || done!=n)) exit 1
            active=done=0
            suffix=(FILENAME==ARGV[1] ? ".sql" : ".out")
        }
        {
            key=$0
            sub(/^[[:space:]]+/, "", key); sub(/[[:space:]]+$/, "", key)
            if (suffix==".sql") {
                if (key ~ /^SELECT \047CIIP:(BEGIN|END):D-[0-9]+\047 FROM DUAL;$/) {
                    sub(/^SELECT \047/, "", key); sub(/\047 FROM DUAL;$/, "", key)
                }
            } else if (!active) {
                if (key ~ /\[ERR-/ || (done && key!="" && key !~ /^CIIP:BEGIN:/)) exit 1
                if (key ~ /^CIIP:TARGET:/) targets++
            }
            if (key ~ /^CIIP:BEGIN:/) {
                if (active || done>=n || key!="CIIP:BEGIN:" id[done+1]) exit 1
                active=done+1
            }
            if (active) print > (dir "/" id[active] suffix)
            else if (!done) print > (dir "/header" suffix)
            else if (key!="") print > (dir "/footer" suffix)
            if (key ~ /^CIIP:END:/) {
                if (!active || key!="CIIP:END:" id[active]) exit 1
                done=active; active=0
            }
        }
        END { if (active || done!=n || targets!=1) exit 1 }
    ' "$sql" "$output"
}

# Names behind the counts. They are queried apart from the rows used for the verdict,
# so a failed names query cannot change the verdict.
altibase_names_sql() {
    local grants="SELECT 'CIIP:NAME:' || CASE WHEN g.GRANTEE_ID = 0 THEN 'PUBLIC' ELSE u.USER_NAME END || ' ' ||
       p.PRIV_NAME || ' ' || o.USER_NAME || '.' ||
       CASE WHEN t.TABLE_NAME IS NULL THEN '(' || g.OBJ_TYPE || ' ' || TRIM(TO_CHAR(g.OBJ_ID)) || ')'
            ELSE t.TABLE_NAME END || ':END'
FROM SYSTEM_.SYS_GRANT_OBJECT_ g
LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_USERS_ o ON o.USER_ID = g.USER_ID
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
LEFT JOIN SYSTEM_.SYS_TABLES_ t ON t.TABLE_ID = g.OBJ_ID AND t.USER_ID = g.USER_ID AND g.OBJ_TYPE IN ('T', 'S')"
    case "$1" in
        D-05|D-09)
            # One row per account with the two tests that the count query adds up.
            bash "$SCRIPT_DIR/${1//-/}_check.sh" --print-sql | sed \
                -e "s/^SELECT 'CIIP:D0[59]:COUNT:' || TRIM(TO_CHAR(COUNT(\*)))/SELECT 'CIIP:NAME:' || USER_NAME/" \
                -e 's/TRIM(TO_CHAR(COUNT(CASE WHEN/(CASE WHEN/' -e "s/THEN 1 END)))/THEN '1' ELSE '0' END)/" ;;
        D-18)
            printf '%s\nWHERE g.GRANTEE_ID = 0;\n' "$grants"
            cat <<'SQL'
SELECT 'CIIP:NAME:PUBLIC ' || p.PRIV_NAME || ':END'
FROM SYSTEM_.SYS_GRANT_SYSTEM_ g
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
WHERE g.GRANTEE_ID = 0;
SQL
            ;;
        D-21) printf "%s\nWHERE g.WITH_GRANT_OPTION = 1 AND (g.GRANTEE_ID = 0 OR u.USER_NAME NOT IN ('SYS', 'SYSTEM_'));\n" "$grants" ;;
    esac
}

# Print one line per queried name. $1 labels the missing names, $2 the listed rows.
# $3 is the least number of names to expect. A row without :END was cut by the client.
altibase_names_display() {
    local line display flags label names=0 cut=0
    if [[ -z "${CIIP_ALTIBASE_NAMES:-}" ]]; then printf '\n- %s: 이름은 제출 자료에 없음' "$1"; return 0; fi
    if [[ ! -f "$CIIP_ALTIBASE_NAMES" ]]; then printf '\n- %s: 이름을 조회하지 못함' "$1"; return 0; fi
    while IFS= read -r line; do
        if [[ "$line" != *:END ]]; then cut=1; continue; fi
        names=$((names+1))
        line="${line#CIIP:NAME:}"; line="${line%:END}"; label="$2"
        if [[ -z "$label" ]]; then
            flags="${line: -4}"; line="${line%:[01]:[01]}"
            case "$flags" in
                :1:0) continue ;;
                :0:1) label="기준 미충족 계정" ;;
                *) label="확인 필요 계정" ;;
            esac
        fi
        ciip_display_name display "$line"
        printf '\n- %s: %s' "$label" "$display"
    done < "$CIIP_ALTIBASE_NAMES"
    if (( cut || names < $3 )); then printf '\n- %s: 이름을 모두 읽지 못함 (읽은 이름 %s건)' "$1" "$names"; fi
}

altibase_record_query() {
    local shown sql delimiter=SQL
    sql=$(cat -- "$1")
    while [[ $'\n'"$sql"$'\n' == *$'\n'"$delimiter"$'\n'* ]]; do delimiter="CIIP_$delimiter"; done
    printf -v shown "ISQL_CONNECTION=TCP %s -s 127.0.0.1 -port %s -silent /nolog <<'%s'\nCONNECT %s/\"(비밀번호 생략)\";\n%s\n%s" \
        "$(command_quote "$client")" "$port" "$delimiter" "$user" "$sql" "$delimiter"
    command_raw "$shown" "$2" "$3"
}

# One authorized iSQL connection per invocation. Never put credentials on argv or in reports.
altibase_auto_catalog() (
    local directory="$1" login="${CIIP_ALTIBASE_ISQL_LOGIN_FILE:-}" port="${CIIP_ALTIBASE_PORT:-20300}"
    shift
    [[ -n "$login" && -n "${CIIP_ALTIBASE_TARGET:-}" ]] || return 0
    [[ -f "$login" && ! -L "$login" && -O "$login" ]] || return 0
    local mode
    # 일괄 조회는 세션 하나를 공유한다. SQL과 출력은 환경변수로 넘기지 않는다.
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then CIIP_COMMAND_LOG="$directory/session.log"; fi
    mode=$(command_exec stat -c '%a' "$login" 2>/dev/null || command_exec stat -f '%Lp' "$login" 2>/dev/null) || return 0
    [[ "$mode" == 400 || "$mode" == 600 ]] || return 0
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 0
    local client
    client=$(command -v isql) || return 0
    # A vendor client must come from the explicitly selected installation.
    [[ -n "${ALTIBASE_HOME:-}" && -x "$ALTIBASE_HOME/bin/isql" && "$client" -ef "$ALTIBASE_HOME/bin/isql" ]] || return 0
    set +x
    local user password extra id field prefix
    { IFS= read -r user && IFS= read -r password && ! IFS= read -r extra; } < "$login" || return 0
    [[ "$user" =~ ^[A-Za-z][A-Za-z0-9_]*$ && "$password" =~ ^[A-Za-z0-9_@%+.#!-]+$ ]] || return 0
    altibase_private_query() {
        local rc=0 log row j
        set -o pipefail
        # 접속문이 되돌아와도 비밀번호가 임시 파일에 쓰이지 않게 한다.
        bash -c 'ulimit -f 16384 || exit 1; exec "$@" <&3 3<&-' _ \
            env ISQL_CONNECTION=TCP "$client" -s 127.0.0.1 -port "$port" -silent /nolog \
            3< <(printf 'CONNECT %s/"%s";\n' "$user" "$password"; cat "$1") 2>/dev/null |
            ( ulimit -f 16384 || exit 1
              CIIP_LOGIN="$user" LC_ALL=C awk '
                BEGIN { login=ENVIRON["CIIP_LOGIN"] }
                match(toupper($0), "(^|[[:space:]>])CONNECT[[:blank:]]+" toupper(login) "/") {
                    prefix=substr($0,1,RSTART+RLENGTH-1)
                    tail=substr($0,RSTART+RLENGTH)
                    sub(/^("[^"]*"?|[^;[:space:]]+)/, "\"(비밀번호 생략)\"", tail)
                    $0=prefix tail
                }
                { print }
              ' ) > "$2" || rc=$?
        if [[ "$rc" == 0 && "$1" == "$directory/queries.sql" ]] && (( ${#ids[@]} > 1 )) &&
           altibase_split_session "$directory" "${ids[*]}" "$1" "$2"; then
            for (( j=0; j<${#ids[@]}; j++ )); do
                row="${ids[j]}"
                log="$directory/session-${fields[j]}.log"
                cp -- "$CIIP_COMMAND_LOG" "$log"
                cp -- "$CIIP_COMMAND_LOG.text" "$log.text"
                cat "$directory/header.sql" "$directory/$row.sql" "$directory/footer.sql" > "$directory/item.sql"
                cat "$directory/header.out" "$directory/$row.out" > "$directory/item.out"
                CIIP_COMMAND_LOG="$log" altibase_record_query "$directory/item.sql" "$directory/item.out" 0
                printf '%s\n' "${ids[*]}" > "$log.ids"
            done
        else
            altibase_record_query "$1" "$2" "$rc"
        fi
        return "$rc"
    }
    if [[ "${1:-}" == --live-scope ]]; then
        { altibase_scope_query; echo 'EXIT;'; } > "$directory/scope.sql"
        altibase_private_query "$directory/scope.sql" "$directory/scope.out" &&
            altibase_extract_scoped "$directory/scope.out" >/dev/null && : > "$directory/confirmed"
        return 0
    fi
    local -a ids=() fields=() prefixes=()
    for id in "$@"; do
        case "$id" in
            D-02|D-06) field=ACCOUNT_EVIDENCE; prefix=D02 ;;
            D-03) field=PASSWORD_POLICY_EVIDENCE; prefix=D03 ;;
            D-04) field=GRANT_EVIDENCE; prefix=D04ADMIN ;;
            D-05) field=PASSWORD_REUSE_EVIDENCE; prefix=D05 ;;
            D-09) field=LOGIN_LIMIT_EVIDENCE; prefix=D09 ;;
            D-18) field=PUBLIC_GRANT_EVIDENCE; prefix=D18 ;;
            D-20) field=OBJECT_OWNER_EVIDENCE; prefix=D20 ;;
            D-21) field=GRANT_OPTION_EVIDENCE; prefix=D21 ;;
            D-25) field=RUNNING_BUILD_EVIDENCE; prefix=D25 ;;
            D-26) field=AUDIT_POLICY_EVIDENCE; prefix=D26 ;;
            *) continue ;;
        esac
        local var="CIIP_ALTIBASE_$field"
        [[ -z "${!var:-}" && ! -f "$directory/$field" && ! -e "$directory/planned-$field" ]] || continue
        : > "$directory/planned-$field"
        ids+=("$id"); fields+=("$field"); prefixes+=("$prefix")
    done
    (( ${#ids[@]} )) || return 0
    local sql="$directory/queries.sql" output="$directory/session.out" i
    altibase_scope_query > "$sql"
    for id in "${ids[@]}"; do
        printf "SELECT 'CIIP:BEGIN:%s' FROM DUAL;\n" "$id" >> "$sql"
        # D-26 needs only its first statement. An error in the rows kept for review would discard it.
        bash "$SCRIPT_DIR/${id//-/}_check.sh" --print-sql |
            awk -v id="$id" '!done { print } id=="D-26" && /;[[:space:]]*$/ { done=1 }' >> "$sql" || return 0
        printf "SELECT 'CIIP:END:%s' FROM DUAL;\n" "$id" >> "$sql"
    done
    printf 'EXIT;\n' >> "$sql"
    # Pass the login and SQL on a private descriptor, including when the worker runs in the background.
    for (( i=0; i<${#ids[@]}; i++ )); do
        : > "$directory/source-${fields[i]}"
    done
    altibase_private_query "$sql" "$output" || return 0
    # Keep separately delimited query results when the account lacks one catalog grant.
    CIIP_MARKER="$(altibase_scope_marker)" awk '
        BEGIN { target=ENVIRON["CIIP_MARKER"] }
        { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
        /^CIIP:BEGIN:/ { queries=1 }
        /\[ERR-/ && !queries { bad=1 }
        /^CIIP:TARGET:/ { seen++; if ($0 != target) bad=1 }
        END { if (bad || seen != 1) exit 1 }
    ' "$output" || return 0
    for (( i=0; i<${#ids[@]}; i++ )); do
        if CIIP_ID="${ids[i]}" CIIP_PREFIX="CIIP:${prefixes[i]}:" awk '
            BEGIN { id=ENVIRON["CIIP_ID"]; prefix=ENVIRON["CIIP_PREFIX"] }
            { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
            $0 == "CIIP:BEGIN:" id { started++; active=1; next }
            $0 == "CIIP:END:" id { ended++; active=0; next }
            active && /\[ERR-/ { bad=1 }
            active && index($0, prefix) == 1 { rows++; print }
            END { if (started != 1 || ended != 1 || active || bad || !rows) exit 1 }
        ' "$output" > "$directory/query-output"; then
            mv "$directory/query-output" "$directory/${fields[i]}"
            : > "$directory/live-${fields[i]}"
        fi
        rm -f -- "$directory/query-output"
    done
    # This session connected, so asking for names does not repeat a failed login.
    for (( i=0; i<${#ids[@]}; i++ )); do
        [[ -f "$directory/live-${fields[i]}" ]] || continue
        case "${ids[i]}" in D-05|D-09|D-18|D-21) ;; *) continue ;; esac
        LC_ALL=C awk -F: '
            $3=="COUNT" && NF==7 && $4!=$5 { listed=1 }
            $3=="COUNT" && NF==6 && $5>0 { listed=1 }
            $3=="COUNT" && NF==5 && $4>0 { listed=1 }
            END { exit !listed }
        ' "$directory/${fields[i]}" || continue
        { altibase_scope_query; altibase_names_sql "${ids[i]}"; echo 'EXIT;'; } > "$directory/names.sql"
        local log="$CIIP_COMMAND_LOG"
        if [[ -s "$directory/session-${fields[i]}.log.text" ]]; then log="$directory/session-${fields[i]}.log"; fi
        if CIIP_COMMAND_LOG="$log" altibase_private_query "$directory/names.sql" "$directory/names.out" &&
           altibase_extract_scoped "$directory/names.out" > "$directory/names.rows"; then
            LC_ALL=C sed -n 's/^[[:space:]]*\(CIIP:NAME:.*[^[:space:]]\)[[:space:]]*$/\1/p' \
                "$directory/names.rows" > "$directory/names-${fields[i]}"
            [[ -s "$directory/names-${fields[i]}" ]] || rm -f -- "$directory/names-${fields[i]}"
        fi
        rm -f -- "$directory/names.sql" "$directory/names.out" "$directory/names.rows"
    done
)

altibase_capture() { altibase_record=("$@"); }

altibase_evaluate() {
    local field var
    if [[ -z "${CIIP_ALTIBASE_TARGET:-}" ]]; then
        for field in $(altibase_fields "$ITEM_ID"); do
            var="CIIP_ALTIBASE_$field"
            local "$var="
        done
    fi
    altibase_check "$@"
}

altibase_preview() {
    local id="$1" directory="$2"
    printf '%s\n' '자료를 받기 전 결과입니다. 제출한 자료에 따라 바뀔 수 있습니다.' >&2 || :
    if [[ -f "$directory/auto-$id" ]]; then
        ciip_show_item < "$directory/auto-$id"
    else
        # Bash 4.4 empties a local array that is initialized from its own name.
        local -a original_record=("${altibase_record[@]}")
        altibase_prepare_record
        preview_summary="${altibase_record[4]}"
        preview_evidence="${altibase_record[5]}"
        if [[ -n "${CIIP_COMMAND_LOG:-}" && ! -s "$CIIP_COMMAND_LOG.reason" ]]; then
            command_none "DB 조회나 수집 명령을 실행하지 않음"
        fi
        ciip_preview_result "${altibase_record[@]}"
        altibase_record=("${original_record[@]}")
    fi
}

altibase_run() (
    local -a altibase_record=()
    local scratch adopted_target statement="" interrupted=0
    local preview_summary="" preview_evidence=""
    umask 077
    altibase_target || return 1
    command_log_start
    if is_runall_mode && [[ -n "${CIIP_ALTIBASE_SESSION_LOG:-}" && -s "$CIIP_ALTIBASE_SESSION_LOG.text" ]]; then
        cat -- "$CIIP_ALTIBASE_SESSION_LOG" >> "$CIIP_COMMAND_LOG"
        cat -- "$CIIP_ALTIBASE_SESSION_LOG.text" >> "$CIIP_COMMAND_LOG.text"
        : > "$CIIP_COMMAND_LOG.raw"
    fi
    scratch=$(mktemp -d) || return 1
    trap "$(printf 'command_log_clear; rm -rf -- %q' "$scratch")" EXIT
    # 상위 일괄 실행이 넘긴 직접 조회 표시는 그 실행이 만든 조회 결과가 함께 있을 때만 유지한다.
    local inherited_live="${CIIP_ALTIBASE_LIVE:-}" inherited_names="${CIIP_ALTIBASE_NAMES:-}" field path
    if [[ "$inherited_live" == 1 ]]; then
        inherited_live=""
        for field in GRANT_EVIDENCE OBJECT_OWNER_EVIDENCE GRANT_OPTION_EVIDENCE; do
            path="CIIP_ALTIBASE_$field"; path="${!path:-}"
            [[ " $(altibase_fields "$ITEM_ID") " == *" $field "* && "$path" == */forward-"$field" ]] || continue
            if [[ -f "${path%/*}/live-$field" ]]; then inherited_live=1; fi
        done
    fi
    adopted_target="${CIIP_ALTIBASE_TARGET:-}"
    altibase_import "$scratch" "$ITEM_ID"
    altibase_apply_input "$ITEM_ID" "$scratch"
    if is_runall_mode; then CIIP_ALTIBASE_LIVE="$inherited_live"; CIIP_ALTIBASE_NAMES="$inherited_names"; fi
    altibase_evaluate "$@"
    if ! is_runall_mode && [[ "${altibase_record[3]}" == MANUAL ]]; then
        if [[ ! -f "$scratch/eof" ]]; then altibase_ask_target; fi
        if [[ "$adopted_target" != "${CIIP_ALTIBASE_TARGET:-}" ]]; then
            altibase_import "$scratch" "$ITEM_ID"
            altibase_apply_input "$ITEM_ID" "$scratch"
        fi
        altibase_auto_catalog "$scratch" "$ITEM_ID"
        altibase_apply_input "$ITEM_ID" "$scratch"
        altibase_evaluate "$@"
        if [[ "${altibase_record[3]}" == MANUAL ]]; then altibase_collect "$ITEM_ID" "$scratch"; fi
        altibase_apply_input "$ITEM_ID" "$scratch"
        altibase_evaluate "$@"
        if [[ -s "$scratch/statement-$ITEM_ID" ]]; then
            ciip_load_statement statement < "$scratch/statement-$ITEM_ID" || return 1
            if [[ -f "$scratch/interrupted-$ITEM_ID" ]]; then interrupted=1; fi
        fi
    fi
    if [[ -z "${CIIP_ALTIBASE_TARGET:-}" ]]; then previous_inspection() { return 0; }; fi
    altibase_finish_log
    altibase_prepare_record
    if [[ "$CIIP_INPUT_ENDED" == 1 || -f "$scratch/eof" || ( -n "$preview_summary" && "$preview_summary" == "${altibase_record[4]}" &&
          "$preview_evidence" == "${altibase_record[5]}" ) ]]; then
        CIIP_SKIP_PREVIEW=1
    fi
    save_dual_result "${altibase_record[@]}" "$statement" "$interrupted"
    verify_result_saved "$ITEM_ID"
)

altibase_material_note() {
    local field="$1" path="$2" label count
    case "$field" in
        ACCOUNT_EVIDENCE) label="전체 계정 조회표" ;;
        ACCOUNT_USAGE_EVIDENCE) label="계정 사용 구분표" ;;
        PASSWORD_POLICY_EVIDENCE) label="계정별 비밀번호 사용 기간·복잡도 조회표" ;;
        GRANT_EVIDENCE) label="관리자 권한 부여 내역" ;;
        PASSWORD_REUSE_EVIDENCE) label="비밀번호 재사용 제한 집계" ;;
        LOGIN_LIMIT_EVIDENCE) label="로그인 실패 횟수 제한 집계" ;;
        SYSTEM_TABLE_ACCESS_EVIDENCE) label="시스템 테이블 접근 주체 조회표" ;;
        AUDIT_ACCESS_EVIDENCE) label="감사 저장소 접근 주체 조회표" ;;
        PUBLIC_GRANT_EVIDENCE) label="PUBLIC 권한 집계" ;;
        OBJECT_OWNER_EVIDENCE) label="객체 소유자 조회표" ;;
        GRANT_OPTION_EVIDENCE) label="권한 재부여가 가능한 직접 부여 내역" ;;
        RUNNING_BUILD_EVIDENCE) label="실행 빌드 조회표" ;;
        AUDIT_POLICY_EVIDENCE) label="감사 기록 저장 설정과 정책 대조 결과" ;;
        *) return 0 ;;
    esac
    if [[ -z "${CIIP_ALTIBASE_TARGET:-}" ]]; then
        printf -- '- %s: 확인 불가 (대상 DB 미지정)' "$label"
    elif [[ -n "$path" ]]; then
        if [[ ! -f "$path" || ! -r "$path" ]] ||
           ! count=$(LC_ALL=C awk -v field="$field" '
               field == "ACCOUNT_USAGE_EVIDENCE" || /^[[:blank:]]*CIIP:/ { n++ }
               END { print n+0 }' < "$path") ||
           [[ ! "$count" =~ ^[0-9]+$ ]]; then
            printf -- '- %s: 확인 불가 (자료 읽기 실패)' "$label"
        elif [[ "$field" == ACCOUNT_USAGE_EVIDENCE ]]; then
            printf -- '- %s: 본문 %s행' "$label" "$count"
        elif [[ "$count" == 0 ]]; then
            printf -- '- %s: 증적 표식 미확인 (0행)' "$label"
        else
            printf -- '- %s 증적 표식: %s행' "$label" "$count"
        fi
    elif [[ -f "$scratch/rejected-$field" || -s "$scratch/source-$field" ||
            " ${CIIP_ALTIBASE_UNUSABLE_FIELDS:-} " == *" $field "* ]]; then
        printf -- '- %s: 사용 불가 (파일·대상·포트 또는 조회 오류 확인 필요)' "$label"
    elif [[ -f "$scratch/planned-$field" ||
            ( "$field" != ACCOUNT_USAGE_EVIDENCE && -n "${CIIP_ALTIBASE_SESSION_LOG:-}" ) ]]; then
        printf -- '- %s: 확인 불가 (조회 결과 미확인)' "$label"
    else
        printf -- '- %s: 미제출' "$label"
    fi
}

altibase_prepare_record() {
    if [[ "${altibase_record[3]}" == MANUAL ]]; then
        local field var note
        if [[ -z "${altibase_record[5]}" ]]; then
            for field in $(altibase_fields "$ITEM_ID"); do
                var="CIIP_ALTIBASE_$field"
                [[ "$field" == *_EVIDENCE ]] || continue
                note=$(altibase_material_note "$field" "${!var:-}")
                [[ -z "$note" ]] || altibase_record[5]+="${altibase_record[5]:+$'\n'}$note"
            done
            case "$ITEM_ID" in
                D-02|D-06) altibase_record[5]+="${altibase_record[5]:+$'\n'}- 계정 자료 대조: 확인 불가" ;;
            esac
        elif [[ "$ITEM_ID" == D-06 && -z "${CIIP_ALTIBASE_ACCOUNT_USAGE_EVIDENCE:-}" ]]; then
            # 전체 계정 명세가 이미 있어도 사용 구분표의 제출 상태는 별도로 남긴다.
            note=$(altibase_material_note ACCOUNT_USAGE_EVIDENCE "")
            altibase_record[5]+=$'\n'"$note"
        fi
        if [[ -f "$scratch/rejected-$ITEM_ID" || "${CIIP_ALTIBASE_SCOPE_REJECTED:-0}" == 1 ]]; then
            altibase_record[4]+=" 입력 파일의 대상·포트 또는 조회 오류를 확인하고 증적을 다시 수집하세요."
        fi
        altibase_record[4]+=" 후속 인터뷰에서 대상 인스턴스의 원본 조회 결과와 기관 기준을 대조하세요."
        [[ -n "${altibase_record[5]}" ]] || altibase_record[5]="- 점검 증적: 확인 불가"
    fi
    if is_runall_mode && [[ -n "${CIIP_ALTIBASE_SESSION_LOG:-}" && -s "$CIIP_ALTIBASE_SESSION_LOG.ids" ]]; then
        local ids
        IFS= read -r ids < "$CIIP_ALTIBASE_SESSION_LOG.ids"
        altibase_record[5]+="${altibase_record[5]:+$'\n'}- 조회 방식: 한 접속에서 ${ids// /, }을 함께 조회. 이 항목의 SQL과 출력만 표시"
    fi
    if [[ "${altibase_record[6]}" == 대조* ]]; then
        altibase_record[5]+="${altibase_record[5]:+$'\n'}- 대조 상태: ${altibase_record[6]}"
    fi
    [[ -n "${altibase_record[5]}" ]] || altibase_record[5]="- 점검 증적: 확인 불가"
    altibase_record[6]=""
}

altibase_inventory_counts() {
    local anchor="$1" evidence_id="$2" field="$3" allow_empty="$4" policy_available="$5" policy_input="$6" evidence_file="$7"
    CIIP_DBMS_REQUIRED_ANCHORS="$anchor" CIIP_PREFIX="CIIP:${evidence_id}:" CIIP_FIELD="$field" \
        CIIP_ALLOW_EMPTY="$allow_empty" CIIP_HAS_POLICY="$policy_available" awk '
            BEGIN {
                prefix=ENVIRON["CIIP_PREFIX"]; field=ENVIRON["CIIP_FIELD"]
                allow_empty=ENVIRON["CIIP_ALLOW_EMPTY"]+0; policy_available=ENVIRON["CIIP_HAS_POLICY"]+0
                bom="\357\273\277"
                anchor=ENVIRON["CIIP_DBMS_REQUIRED_ANCHORS"]
                needs_approval=(prefix ~ /^CIIP:(D11|D17|D20):/)
                # Accounts the guide itself excludes from these reviews.
                if (prefix == "CIIP:D02:") exempt["PUBLIC"]=1
                if (prefix ~ /^CIIP:(D11|D17|D20):/) exempt["SYSTEM_"]=1
                if (prefix ~ /^CIIP:(D17|D20):/) exempt["SYS"]=1
                # D-21: 제품 기본 관리자와 카탈로그 소유자는 건수에서도 제외한다.
                if (prefix == "CIIP:D21:") builtin["SYS"]=builtin["SYSTEM_"]=1
            }
            function invalid_value(value) {
                return value == "" || value ~ /[[:cntrl:]]/ ||
                    (field == "GRANT" && value !~ /^[^|]+\|(BUILTIN|(SYSTEM|ROLE):[^|]+)$/)
            }
            FNR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
            { sub(/\r$/, "") }
            # D-21의 승인 목록은 직접 부여 여부를 판단하는 증적이 아니다.
            FILENAME == ARGV[1] && prefix == "CIIP:D21:" && (invalid_value($0) || index($0, bom)) {
                policy_error=1
                policy_available=0
                next
            }
            index($0, bom) { invalid=1 }
            FILENAME == ARGV[1] {
                if (invalid_value($0)) invalid=1
                policy_rows++
                approved["account:" $0]=1
                next
            }
            {
                sub(/^[[:blank:]]+/, "")
                sub(/[[:blank:]]+$/, "")
                if ($0 ~ /^(\[ERR-[[:xdigit:]]+|TB[RS]-[0-9]+)[[:blank:]]*:/) invalid=1
                if ($0 == substr(prefix, 1, length(prefix)-1)) invalid=1
                if (index($0, prefix) != 1) next
                $0=substr($0, length(prefix)+1)
            }
            /^COUNT:/ {
                count_seen++
                if ($0 !~ /^COUNT:(0|[1-9][0-9]*):END$/ ||
                    ($0 == "COUNT:0:END" && !allow_empty)) invalid=1
                sub(/^COUNT:/, "")
                sub(/:END$/, "")
                inventory_size=$0+0
                next
            }
            index($0, field ":") == 1 {
                if ($0 !~ /:END$/) { invalid=1; next }
                $0=substr($0, length(field)+2)
                sub(/:END$/, "")
                key="account:" $0
                if (invalid_value($0) || key in seen) invalid=1
                seen[key]=1
                if ($0 in builtin) { exempted++; next }
                observed++
                if (prefix=="CIIP:D21:") direct[observed]=$0
                if (prefix == "CIIP:D21:" && $0 == "PUBLIC") {
                    public_grants++
                    if (policy_available && !(key in approved)) excess++
                } else if ($0 in exempt || (prefix == "CIIP:D04ADMIN:" && $0 ~ /^(SYS|SYSTEM_)[|]/)) {
                    # D-04: the guide reviews ordinary accounts, not the built-in administrators.
                    reviewed++
                    next
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                    missing[excess]=$0
                }
                next
            }
            { invalid=1 }
            END {
                if (invalid || count_seen != 1 || inventory_size != observed+exempted || (!policy_available && observed && !public_grants && prefix != "CIIP:D21:" &&
                     !(prefix ~ /^CIIP:(D04ADMIN|D20):/ && reviewed == observed))) exit 1
                if (policy_error && (!observed)) exit 1
                if (needs_approval && policy_available && !policy_rows) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                if (prefix=="CIIP:D21:") print observed+0, excess+0, public_grants+0, policy_error+0
                else print observed+0, excess+0, public_grants+0
                if (prefix=="CIIP:D21:") {
                    for (i=1; i<=observed; i++)
                        print "- 직접 부여 대상: " direct[i] (policy_available ? "" : " (승인 미확인)")
                    exit
                }
                label=(field=="GRANT" ? "권한 부여" : "계정")
                if (prefix=="CIIP:D11:") label="시스템 테이블 접근 주체"
                if (prefix=="CIIP:D17:") label="감사 저장소 접근 주체"
                if (prefix=="CIIP:D20:") label="객체 소유자"
                for (i=1; i<=excess; i++) if (i in missing)
                    print "- 승인 목록에 없는 " label ": " missing[i]
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file"
}
