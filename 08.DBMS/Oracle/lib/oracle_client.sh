#!/bin/bash
oracle_log_query() {
    local sql="$1" delimiter=SQL
    while [[ $'\n'"$sql"$'\n' == *$'\n'"$delimiter"$'\n'* ]]; do delimiter="CIIP_$delimiter"; done
    command_raw "sqlplus -L -s /nolog <<'$delimiter'"$'\n'"$sql"$'\n'"$delimiter" "$2" "$3"
}

# Read only the display copy. The native-export parser used for decisions is independent.
oracle_batch_evidence() {
    local dir="${CIIP_ORACLE_REPORT_DIR:-}" code="$1" rc ids sql output
    [[ -n "$dir" && -r "$dir/status" && -r "$dir/sql" && -r "$dir/output" ]] || return 0
    ids=$(LC_ALL=C awk '/^PROMPT CIIP:FIELD:CATALOG_D[0-9][0-9]:END$/ {
        printf "%sD-%s", (n++ ? ", " : ""), substr($0,length($0)-5,2)
    }' "$dir/sql")
    [[ ", $ids, " == *", D-${code#D}, "* ]] || return 0
    IFS= read -r rc < "$dir/status" || return 0
    output="$dir/$code.out"
    if [[ "$rc" == 0 ]] && LC_ALL=C CIIP_WANTED="$code" CIIP_OUT="$output" awk '
        BEGIN { wanted=ENVIRON["CIIP_WANTED"]; out=ENVIRON["CIIP_OUT"] }
        NR==FNR {
            if ($0 ~ /^PROMPT CIIP:FIELD:CATALOG_D[0-9][0-9]:END$/) {
                id=substr($0,length($0)-6,3)
                if (expected[id]++) bad=1
            }
            next
        }
        { line=$0; sub(/\r$/, "", line) }
        line ~ /^CIIP:TARGET:/ {
            if (active || target!="") bad=1
            target=$0; next
        }
        line ~ /^CIIP:FIELD:/ {
            id=substr(line,length(line)-6,3)
            if (active || !expected[id] || seen[id]++ || !length(target) ||
                line!="CIIP:FIELD:CATALOG_" id ":END") bad=1
            active=id
            if (id==wanted) print target > out
            target=""
        }
        !active || active==wanted { print > out }
        line ~ /^CIIP:COMPLETE:/ {
            if (!active || line!="CIIP:COMPLETE:" active ":END") bad=1
            active=""
        }
        END {
            for (id in expected) if (seen[id]!=1) bad=1
            if (active || length(target) || bad) exit 1
        }
    ' "$dir/sql" "$dir/output"; then
        sql=$(LC_ALL=C CIIP_WANTED="$code" awk '
            BEGIN { wanted=ENVIRON["CIIP_WANTED"] }
            /^WHENEVER SQLERROR CONTINUE$/ { body=1; block="" }
            !body { print; next }
            { block=block $0 "\n" }
            /^PROMPT CIIP:COMPLETE:/ {
                if ($0=="PROMPT CIIP:COMPLETE:" wanted ":END") printf "%s",block
                body=0
            }
        ' "$dir/sql")
        oracle_batch_code="$code"
        oracle_batch_note="- 조회 방식: 한 접속에서 ${ids}을 함께 조회. 이 항목의 SQL과 출력만 표시"
    else
        sql=$(cat -- "$dir/sql")
        output="$dir/output"
        oracle_batch_note="- 조회 방식: 한 접속에서 ${ids}을 함께 조회. 공동 조회 실패 또는 표식 이상으로 전체 SQL과 출력 표시"
    fi
    oracle_log_query "$sql" "$output" "$rc"
}

# Run an item query through the local SQL*Plus client.
run_oracle_live_sql() {
    local query="$1"
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}"
    local port="${DBMS_PORT:-${ORACLE_PORT:-1521}}"
    local service="${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}"
    local user="${DBMS_USER:-${ORACLE_USER:-system}}"
    local password="${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}"
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ &&
       "$port" =~ ^[0-9]{1,5}$ && "$service" =~ ^[A-Za-z0-9_.-]+$ &&
       "$user" =~ ^[A-Za-z][A-Za-z0-9_$#]*$ && -n "$password" &&
       "$password" != *'"'* && "$password" != *$'\n'* && "$password" != *$'\r'* ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    command -v sqlplus >/dev/null 2>&1 || { command_none "sqlplus 명령 없음"; return 127; }
    local header body shown log=/dev/null rc=0
    local -a statuses
    header=$'WHENEVER OSERROR EXIT FAILURE\nWHENEVER SQLERROR EXIT FAILURE\nSET DEFINE OFF ECHO OFF VERIFY OFF'
    body=$("$query"; printf '\nEXIT SUCCESS')
    shown="$header"$'\n'"CONNECT $user/\"(비밀번호 생략)\"@//$host:$port/$service"$'\n'"$body"
    if [[ -n "${oracle_batch_dir:-}" && "$query" == oracle_probe_sql ]]; then
        log="$oracle_batch_dir/output"
        printf '%s\n' "$shown" > "$oracle_batch_dir/sql"
    elif [[ -n "${CIIP_COMMAND_DIR:-}" ]]; then
        if ! log=$(umask 077; mktemp "$CIIP_COMMAND_DIR/sqlplus.XXXXXXXX") ||
           [[ ! -f "$log" || -L "$log" || "$log" != "$CIIP_COMMAND_DIR"/sqlplus.???????? ]]; then
            command_log_failed
            log=/dev/null
        fi
    fi
    # Redact echoed CONNECT credentials before any temporary file, including
    # native-export. Keep the SQL*Plus status independently of the log writer.
    {
        printf '%s\n' "$header"
        printf 'CONNECT %s/"%s"@//%s:%s/%s\n' "$user" "$password" "$host" "$port" "$service"
        printf '%s\n' "$body"
    } | (
        unset DBMS_PASSWORD ORACLE_PASSWORD
        exec sqlplus -L -s /nolog 2>/dev/null
    ) | LC_ALL=C sed 's@\([Cc][Oo][Nn][Nn][Ee][Cc][Tt][ 	][ 	]*[A-Za-z0-9_$#][A-Za-z0-9_$#]*/\)"[^"]*"@\1"(비밀번호 생략)"@g' |
        oracle_check_redaction |
        tee "$log" && statuses=("${PIPESTATUS[@]}") || statuses=("${PIPESTATUS[@]}")
    rc=${statuses[1]}
    if (( statuses[2] != 0 || statuses[3] != 0 || (statuses[4] != 0 && statuses[4] != 141) )); then
        command_log_failed
        rc=125
    fi
    if declare -F dbms_reference_track >/dev/null && dbms_reference_track; then
        local ref_ora=""
        if [[ "$log" != /dev/null && -f "$log" ]]; then
            ref_ora=$(LC_ALL=C awk '/^ORA-[0-9]+:/ {print substr($0,1,10)}' "$log" 2>/dev/null) || ref_ora=""
        fi
        if [[ -n "$ref_ora" ]]; then dbms_reference_connection 1 "$ref_ora" || :
        else dbms_reference_connection "$rc" "" || :; fi
    fi
    if [[ -n "${oracle_batch_dir:-}" && "$query" == oracle_probe_sql ]]; then
        printf '%s\n' "$rc" > "$oracle_batch_dir/status"
    elif [[ "$log" != /dev/null ]]; then
        oracle_log_query "$shown" "$log" "$rc"
        rm -f -- "$log"
    fi
    return "$rc"
}


# Never forward an unchanged login token to tee, even if sed passes it through.
# Use the caller's local password without putting it in an external command's argv.
oracle_check_redaction() {
    local line rc=0 LC_ALL=C
    while :; do
        IFS= read -r line || rc=$?
        [[ "$line" != *"/\"$password\"@"* ]] || return 125
        if (( rc )); then printf '%s' "$line"; break; fi
        printf '%s\n' "$line" || return 125
    done
}

run_oracle_sql() {
    local query="$1" live field variable input records
    field="CATALOG_${ITEM_ID//-/}"
    variable="CIIP_ORACLE_$field"
    input="${!variable:-}"
    if [[ -z "${CIIP_ORACLE_NATIVE_DIRECTORY:-}" || "$input" != "$CIIP_ORACLE_NATIVE_DIRECTORY/native-$field" ]]; then
        if live=$(run_oracle_live_sql "$query"); then
            printf '%s\n' "$live"
            return 0
        fi
    fi
    [[ -n "$input" && -f "$input" && ! -L "$input" && -r "$input" ]] || return 1
    records=$(oracle_read_evidence "$field" "$input" rows) || return 1
    case "$query" in
        query_patch_version_inventory) printf '%s\n' "$records" | awk '/^CIIP:D25:VERSION:/' ;;
        query_patch_status_inventory) printf '%s\n' "$records" | awk '/^CIIP:D25:PATCH:/' ;;
        *) printf '%s\n' "$records" ;;
    esac
}
