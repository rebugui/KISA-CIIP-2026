#!/bin/bash
# Altibase 점검에서만 쓰는 증적 수집, 입력 및 재평가.
source "$SCRIPT_DIR/lib/results.sh" || return 1
source "$SCRIPT_DIR/lib/bounded_check.sh" || return 1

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
        printf '%s\n' 'DBA 증적을 입력하려면 로컬 대상 DB의 이름(DB_NAME)을 입력하세요. Enter 또는 EOF는 생략합니다.' >&2
        if ciip_read_input_line reply && [[ -n "$reply" ]]; then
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
    LC_ALL=C awk -v marker="$(altibase_scope_marker)" '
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
                ! type command_ran >/dev/null 2>&1 || command_ran "DBA 제출 자료 읽기: $path"
                dbms_note_source "$directory/source-$field" "DBA 제출 자료 읽기: $path"
            fi
            if [[ -f "$path" && ! -L "$path" && -r "$path" ]] &&
               (ulimit -f 16384; cp -P -- "$path" "$directory/source") 2>/dev/null &&
               [[ -f "$directory/source" && ! -L "$directory/source" ]] &&
               altibase_extract_scoped "$directory/source" > "$directory/payload"; then
                mv "$directory/payload" "$directory/$field"
            else
                : > "$directory/rejected-$id"
            fi
            rm -f -- "$directory/source" "$directory/payload"
        done
    done
}

# What the collecting process ran or read for a field; item processes replay it.
dbms_note_source() { printf '%s' "$2" | tr '\r\n\t' '   ' > "$1"; }

altibase_apply_input() {
    local field var
    # 도구가 직접 조회한 D-21 자료만 0건 양호를 낼 수 있다.
    if [[ "$1" == D-21 ]]; then
        export CIIP_ALTIBASE_D21_LIVE=""
        [[ ! -f "$2/live-GRANT_OPTION_EVIDENCE" ]] || CIIP_ALTIBASE_D21_LIVE=1
    fi
    for field in $(altibase_fields "$1"); do
        var="CIIP_ALTIBASE_$field"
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
    local id="$1" directory="$2" field var line valid query_script accepts_statement
    [[ -n "${CIIP_ALTIBASE_TARGET:-}" ]] || return 0
    for field in $(altibase_fields "$id"); do
        var="CIIP_ALTIBASE_$field"
        [[ -z "${!var:-}" && ! -e "$directory/$field" && ! -e "$directory/asked-$field" && ! -e "$directory/eof" ]] || continue
        : > "$directory/asked-$field"
        printf '[%s] 대상 DB %s, 자료 %s\n' "$id" "$CIIP_ALTIBASE_TARGET" "$field" >&2
        query_script="$SCRIPT_DIR/${id//-/}_check.sh"
        if [[ ! -f "$directory/query-$id" ]] &&
           [[ "$id" != D-17 ]] && [[ "$id" != D-07 ]] && [[ "$id" != D-10 ]]; then
            printf '%s\n' '승인된 로컬 DB의 같은 세션에서 대상명과 항목을 조회하세요.' >&2
            altibase_scope_query >&2
            bash "$query_script" --print-sql >&2
            : > "$directory/query-$id"
        fi
        accepts_statement=0
        case "$field" in
            APPROVED_*|*_APPROVED_*|ACCOUNT_USAGE_EVIDENCE|PASSWORD_POLICY_MAX_DAYS|DEFAULT_ACCOUNT_EVIDENCE|SYSTEM_TABLE_ACCESS_EVIDENCE|AUDIT_ACCESS_EVIDENCE|AUDIT_POLICY_EVIDENCE)
                accepts_statement=1
                printf '%s\n' '검토한 승인 문서·기록을 같은 DB의 자료와 대조한 증적 파일의 절대경로를 입력하세요. 담당자 설명만 있으면 진술을 입력한 뒤 한 줄에 . 을 쓰세요. Enter는 생략합니다.' >&2
                ;;
            *)
                printf '%s\n' '첫 조회의 대상 행과 두 번째 조회의 전체 결과를 붙여 넣으세요. 비밀번호는 입력하지 마세요.' >&2
                ;;
        esac
        printf '%s\n' '첫 줄 Enter는 생략, 붙여넣기 종료는 한 줄에 . 입니다. 파일은 첫 줄에 절대경로를 입력하세요.' >&2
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
                    printf '%s\n' '입력한 설명은 담당자 진술로 기록합니다. 승인 여부는 원본 자료로 확인해야 합니다.' >&2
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
        else
            printf '%s\n' '대상 DB를 증적으로 확인하지 못해 이 자료를 적용하지 않았습니다.' >&2
        fi
        rm -f -- "$directory/input" "$directory/payload"
    done
}

# One authorized iSQL connection per invocation. Never put credentials on argv or in reports.
altibase_auto_catalog() (
    local directory="$1" login="${CIIP_ALTIBASE_ISQL_LOGIN_FILE:-}" port="${CIIP_ALTIBASE_PORT:-20300}"
    shift
    [[ -n "$login" && -n "${CIIP_ALTIBASE_TARGET:-}" ]] || return 0
    [[ -f "$login" && ! -L "$login" && -O "$login" ]] || return 0
    local mode
    mode=$(stat -c '%a' "$login" 2>/dev/null || stat -f '%Lp' "$login" 2>/dev/null) || return 0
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
        ! type command_ran >/dev/null 2>&1 || command_ran "isql -s 127.0.0.1 -port $port -silent /nolog 표준입력: CONNECT $user; $(cat "$1")"
        ciip_bounded_check 20 bash -c 'ulimit -f 16384 || exit 1; exec "$@" <&3 3<&-' _ \
            env ISQL_CONNECTION=TCP "$client" -s 127.0.0.1 -port "$port" -silent /nolog \
            3< <(printf 'CONNECT %s/"%s";\n' "$user" "$password"; cat "$1") > "$2" 2>/dev/null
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
        bash "$SCRIPT_DIR/${id//-/}_check.sh" --print-sql >> "$sql" || return 0
        printf "SELECT 'CIIP:END:%s' FROM DUAL;\n" "$id" >> "$sql"
    done
    printf 'EXIT;\n' >> "$sql"
    # Pass the login and SQL on a private descriptor, including when the worker runs in the background.
    for (( i=0; i<${#ids[@]}; i++ )); do
        dbms_note_source "$directory/source-${fields[i]}" \
            "isql -s 127.0.0.1 -port $port -silent /nolog 표준입력: CONNECT $user; $(bash "$SCRIPT_DIR/${ids[i]//-/}_check.sh" --print-sql)"
    done
    altibase_private_query "$sql" "$output" || return 0
    # Keep separately delimited query results when the account lacks one catalog grant.
    awk -v target="$(altibase_scope_marker)" '
        { sub(/^[[:space:]]+/, ""); sub(/[[:space:]]+$/, "") }
        /^CIIP:BEGIN:/ { queries=1 }
        /\[ERR-/ && !queries { bad=1 }
        /^CIIP:TARGET:/ { seen++; if ($0 != target) bad=1 }
        END { if (bad || seen != 1) exit 1 }
    ' "$output" || return 0
    for (( i=0; i<${#ids[@]}; i++ )); do
        if awk -v id="${ids[i]}" -v prefix="CIIP:${prefixes[i]}:" '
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

altibase_run() (
    local -a altibase_record=()
    local scratch adopted_target statement="" interrupted=0
    umask 077
    altibase_target || return 1
    ! type command_log_start >/dev/null 2>&1 || command_log_start
    scratch=$(mktemp -d) || return 1
    trap 'rm -rf -- "$scratch"' EXIT
    # 상위 일괄 실행이 넘긴 직접 조회 표시는 유지한다.
    local inherited_live="${CIIP_ALTIBASE_D21_LIVE:-}"
    adopted_target="${CIIP_ALTIBASE_TARGET:-}"
    altibase_import "$scratch" "$ITEM_ID"
    altibase_apply_input "$ITEM_ID" "$scratch"
    if is_runall_mode; then CIIP_ALTIBASE_D21_LIVE="$inherited_live"; fi
    altibase_evaluate "$@"
    if ! is_runall_mode && [[ "${altibase_record[3]}" == MANUAL ]]; then
        altibase_ask_target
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
    if [[ "${altibase_record[3]}" == MANUAL ]]; then
        local field var count
        if [[ -z "${altibase_record[5]}" ]]; then
            for field in $(altibase_fields "$ITEM_ID"); do
                var="CIIP_ALTIBASE_$field"
                [[ "$field" == *_EVIDENCE && -f "${!var:-}" && -r "${!var:-}" ]] || continue
                count=$(LC_ALL=C awk '/^[[:blank:]]*CIIP:/ { n++ } END { print n+0 }' < "${!var}") || continue
                altibase_record[5]+="확인한 $field 증적 표식 ${count}행. "
            done
        fi
        if [[ -f "$scratch/rejected-$ITEM_ID" || "${CIIP_ALTIBASE_SCOPE_REJECTED:-0}" == 1 ]]; then
            altibase_record[4]+=" 입력 파일의 대상·포트 또는 조회 오류를 확인하고 증적을 다시 수집하세요."
        fi
        altibase_record[4]+=" 후속 인터뷰에서 대상 인스턴스의 원본 조회 결과와 기관 기준을 대조하세요."
    fi
    if [[ -z "${CIIP_ALTIBASE_TARGET:-}" ]]; then previous_inspection() { return 0; }; fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -f "${CIIP_COMMAND_LOG:-}" ]]; then
        local line
        while IFS= read -r line; do
            [[ -z "$line" ]] || command_ran "$line"
        done <<< "${CIIP_RUNNER_SOURCE:-}"
        # A comparison label stays; the files it read are added after it.
        if [[ "${altibase_record[6]}" == 대조* ]]; then
            local reads
            reads=$(command_report '')
            [[ "$reads" == '실행 없음:'* ]] || altibase_record[6]+="; $reads"
        else
            altibase_record[6]=$(command_report 'DB 조회나 수집 명령을 실행하지 않음')
        fi
    fi
    save_dual_result "${altibase_record[@]}" "$statement" "$interrupted"
    verify_result_saved "$ITEM_ID"
)

altibase_inventory_counts() {
    local anchor="$1" evidence_id="$2" field="$3" allow_empty="$4" policy_available="$5" policy_input="$6" evidence_file="$7"
    CIIP_DBMS_REQUIRED_ANCHORS="$anchor" awk -v prefix="CIIP:${evidence_id}:" -v field="$field" \
            -v allow_empty="$allow_empty" -v policy_available="$policy_available" -v bom=$'\xef\xbb\xbf' '
            BEGIN {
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
            { sub(/\r$/, ""); if (index($0, bom)) invalid=1 }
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
                if (prefix == "CIIP:D21:" && $0 == "PUBLIC") {
                    public_grants++
                    if (policy_available && !(key in approved)) excess++
                } else if ($0 in exempt) {
                    next
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                }
                next
            }
            { invalid=1 }
            END {
                if (invalid || count_seen != 1 || inventory_size != observed+exempted || (!policy_available && observed && !public_grants && prefix != "CIIP:D21:")) exit 1
                if (needs_approval && policy_available && !policy_rows) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                print observed+0, excess+0, public_grants+0
            }
        ' /dev/fd/3 /dev/fd/4 3< "$policy_input" 4< "$evidence_file"
}
