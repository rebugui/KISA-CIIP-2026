#!/bin/bash
DBMS_PRODUCT=CUBRID
DBMS_TARGET_VAR=CIIP_CUBRID_EVIDENCE_TARGET
DBMS_TARGET_PATTERN='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
source "$SCRIPT_DIR/lib/dbms_review.sh" || return 1
if [[ "${1:-}" == --collect-account-evidence ]]; then
    CIIP_COMMAND_LOG="${CIIP_CUBRID_QUERY_LOG:-}"
elif [[ "${1:-}" != --* ]]; then
    command_log_start
    case "${0##*/}" in
        *_run_all.sh) export CIIP_CUBRID_BATCH_LOG="$CIIP_COMMAND_LOG" ;;
        D01_check.sh|D02_check.sh|D04_check.sh|D18_check.sh)
            if is_runall_mode && [[ -n "${CIIP_CUBRID_BATCH_LOG:-}" && -f "$CIIP_CUBRID_BATCH_LOG.failed" ]]; then
                command_log_failed
            fi
            if is_runall_mode && [[ -n "${CIIP_CUBRID_BATCH_LOG:-}" && -s "$CIIP_CUBRID_BATCH_LOG.text" ]]; then
                cat -- "$CIIP_CUBRID_BATCH_LOG" >> "$CIIP_COMMAND_LOG"
                cat -- "$CIIP_CUBRID_BATCH_LOG.text" >> "$CIIP_COMMAND_LOG.text"
                : > "$CIIP_COMMAND_LOG.raw"
            fi ;;
    esac
fi

# 수집기가 기록을 마치기 전에 종료되면 상위 프로세스가 남은 표준출력을 기록한다.
cubrid_query() {
    local dest="$1" shown="" arg rc=0
    local -a codes
    shift
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then "$@" > "$dest"; return; fi
    for arg in "$@"; do shown+="$(command_quote "$arg") "; done
    : > "$CIIP_COMMAND_LOG.output"
    printf '%s' "${shown% }" > "$CIIP_COMMAND_LOG.pending"
    "$@" | cat > "$CIIP_COMMAND_LOG.output" && codes=("${PIPESTATUS[@]}") || codes=("${PIPESTATUS[@]}")
    rc=${codes[0]}
    if (( codes[1] != 0 )); then command_log_failed; return 125; fi
    command_raw "${shown% }" "$CIIP_COMMAND_LOG.output" "$rc"
    : > "$CIIP_COMMAND_LOG.pending"
    cat -- "$CIIP_COMMAND_LOG.output" > "$dest" || { command_log_failed; return 125; }
    return "$rc"
}

cubrid_account_sources() {
    local path
    for path in "$@"; do
        [[ -f "$path" && ! -f "${path%/*}/source-${path##*/}" ]] || continue
        dbms_submission "$path"
    done
    if [[ -s "${CIIP_COMMAND_LOG:-}" ]]; then
        if grep -q '^csql .* -i ' "$CIIP_COMMAND_LOG"; then
            evidence+="${evidence:+$'\n'}- 조회 방식: 한 번의 조회로 D-01, D-02, D-04, D-18을 함께 확인. SQL과 출력은 전체 표시"
        elif grep -q '^csql ' "$CIIP_COMMAND_LOG"; then
            evidence+="${evidence:+$'\n'}- 계정 조회: 카탈로그 형식 확인 단계에서 중단"
        fi
    elif [[ -n "${CIIP_CUBRID_CATALOG_USER:-}" && -n "$DBMS_TARGET" && -z "${CIIP_CUBRID_ACCOUNT_EVIDENCE:-}" ]] &&
         ! command -v csql >/dev/null 2>&1; then
        evidence+="${evidence:+$'\n'}- csql: 명령 없음"
    fi
}

# Only callers' fixed command names are reported, never client stderr or SQL data.
cubrid_require_tools() {
    local tool
    for tool in "$@"; do
        if ! type -P "$tool" >/dev/null 2>&1; then
            printf 'Required CUBRID evidence tool unavailable: %s\n' "$tool" >&2
            return 1
        fi
    done
}

# Check the original bytes before shell or awk can discard an embedded NUL.
# A failed comparison also includes tool/read failures, not just differing bytes.
cubrid_has_no_nul() {
    cubrid_require_tools tr cmp || return 1
    local -a byte_status
    if LC_ALL=C tr -d '\000' < "$1" | cmp -s - "$1"; then
        byte_status=("${PIPESTATUS[@]}")
    else
        byte_status=("${PIPESTATUS[@]}")
    fi
    if (( byte_status[0] == 0 && byte_status[1] == 0 )); then return 0; fi
    echo "CUBRID byte validation could not confirm NUL-free input; check input bytes, file readability and tr/cmp execution." >&2
    return 1
}

cubrid_valid_account_rows() {
    cubrid_has_no_nul "$1" || return 1
    LC_ALL=C awk -F '\t' -v target="$2" -v bom=$'\xef\xbb\xbf' '
    { sub(/\r$/, "") }
    NR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
    index($0, bom) { invalid++; next }
    $1 == "CIIP-CUBRID" {
        if (target == "" || NF != 3 || $2 != "TARGET" || ("db:" $3) != ("db:" target)) invalid++
        headers++
        next
    }
    /^[[:blank:]]*$/ { next }
    NF != 3 || $2 == "" || $2 ~ /[[:cntrl:]]/ { invalid++; next }
    $1 == "D-01" && ($2 == "DBA" || $2 == "PUBLIC") &&
        ($3 == "NO_PASSWORD" || $3 == "REVIEW_INITIAL_PASSWORD_AND_POLICY") {
        if (seen_account[$2]++) invalid++
        accounts++
        next
    }
    $1 == "D-02" && $2 == "ACCOUNT_COUNT" && $3 ~ /^[1-9][0-9]*$/ {
        inventory_count_rows++
        expected = $3 + 0
        next
    }
    $1 == "D-02" && $3 == "REVIEW_ACCOUNT_NECESSITY" {
        if (seen_inventory[$2]++) invalid++
        inventory++
        next
    }
    $1 == "D-04" && $2 == "ACCOUNT_COUNT" && $3 ~ /^[1-9][0-9]*$/ {
        admin_count_rows++
        expected_admins = $3 + 0
        next
    }
    $1 == "D-04" && $3 == "REVIEW_DBA_AUTHORIZATION" {
        if (seen_administrators[$2]++) invalid++
        administrators++
        next
    }
    $1 == "D-18" && ($3 == "-1" || $3 ~ /^[0-9]+$/) {
        if ($2 == "PUBLIC_DBA_ROLE" && $3 ~ /^(-1|0|1)$/) {
            public_dba_role = $3
            restricted_role = ($3 == "-1")
            roles++
            next
        }
        if ($2 == "PUBLIC_TABLE_GRANTS" && $3 ~ /^(-1|0|[1-9][0-9]*)$/) {
            restricted_grants = ($3 == "-1")
            grants++
            next
        }
    }
    { invalid++ }
    END {
        # A submitted excerpt may contain just the control under review.
        # Its item parser checks coverage; never ignore damaged foreign rows.
        # Controls that are present together must still agree with each other.
        if (target != "") {
            if (roles > 1 || grants > 1 || inventory_count_rows > 1 || admin_count_rows > 1) invalid++
            if (roles == 1 && admin_count_rows == 1 && administrators == expected_admins && !restricted_role &&
                public_dba_role != ("PUBLIC" in seen_administrators)) invalid++
            if (inventory_count_rows == 1 && inventory == expected)
                for (admin in seen_administrators) if (!(admin in seen_inventory)) invalid++
            exit (invalid || headers != 1)
        }
        if (!restricted_role && public_dba_role != ("PUBLIC" in seen_administrators)) invalid++
        for (admin in seen_administrators)
            if (!(admin in seen_inventory)) invalid++
        exit !(invalid == 0 && accounts == 2 && inventory_count_rows == 1 && inventory == expected &&
               seen_inventory["DBA"] && seen_inventory["PUBLIC"] &&
               admin_count_rows == 1 && administrators == expected_admins && seen_administrators["DBA"] &&
               roles == 1 && grants == 1 && restricted_role == restricted_grants)
    }
' "$1"
}

# Append the collected names when no approval list could be compared. A list
# without a matching total is incomplete, so its names are not shown.
cubrid_unreviewed_accounts() {
    local label="$2" names name display
    names="$(LC_ALL=C awk -F '\t' -v item="$ITEM_ID" -v label="$3" -v bom=$'\xef\xbb\xbf' '
        NR == 1 && index($0, bom) == 1 { $0=substr($0, length(bom)+1) }
        { sub(/\r$/, "") }
        $1 != item { next }
        $2 == "ACCOUNT_COUNT" && $3 != label { counts++; expected=$3+0; next }
        { names[++total]=$2; seen[$2]=1 }
        END {
            if (counts != 1 || total != expected || !("DBA" in seen) || (item == "D-02" && !("PUBLIC" in seen))) exit 1
            for (i=1; i<=total; i++) print names[i]
        }
    ' < "$1")" || return 0
    evidence+=$'\n'"- 확인한 계정: $(wc -l <<< "$names" | tr -d '[:space:]')개"
    while IFS= read -r name; do
        ciip_display_name display "$name"
        evidence+=$'\n'"- $label: $display"
    done <<< "$names"
}

collect_account_evidence() (
umask 077

database="${1:-}"
account="${2:-dba}"
if [[ $# -lt 1 || $# -gt 2 || ! "$database" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$ ||
      ! "$account" =~ ^[A-Za-z0-9_][A-Za-z0-9_]*$ ]]; then
    echo "Usage: bash ${0##*/} --collect-account-evidence database[@host] [catalog_user]" >&2
    exit 2
fi

cubrid_require_tools csql mktemp rm tr cmp awk grep cat || return 1

client=(csql -C -r -u "$account" -t -N)
work_dir=$(mktemp -d) || return 1
trap "$(printf 'rm -rf -- %q' "$work_dir")" EXIT
catalog="$work_dir/catalog"
cubrid_query "$catalog" "${client[@]}" -c "SELECT attr_name FROM db_attribute WHERE class_name = 'db_auth';" "$database" || return 1
cubrid_has_no_nul "$catalog" || return 1
if ! LC_ALL=C awk '
    /^[[:space:]]*$/ { next }
    !/^[A-Za-z_][A-Za-z0-9_]*$/ || seen[$0]++ { exit 1 }
' < "$catalog"; then
    echo "Malformed CUBRID authorization catalog output." >&2
    exit 1
fi
if grep -qx object_name < "$catalog" && grep -qx object_type < "$catalog" &&
   grep -qx owner_name < "$catalog"; then
    query=account_evidence.sql
elif grep -qx class_name < "$catalog"; then
    if grep -qx owner_name < "$catalog"; then
        query=account_evidence_11_2.sql
    else
        query=account_evidence_legacy.sql
    fi
else
    echo "Could not determine the CUBRID authorization catalog layout." >&2
    exit 1
fi

snapshot="$work_dir/evidence"
case "$query" in
        account_evidence.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID account evidence for D-01, D-02, and D-04.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

WITH authorized_users AS (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
)
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND a.object_type IN ('CLASS', 'VCLASS')
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.owner_name = a.owner_name AND c.class_name = a.object_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
        account_evidence_11_2.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID 11.2 account evidence for D-01, D-02, D-04, and D-18.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

WITH authorized_users AS (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
)
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.owner_name = a.owner_name AND c.class_name = a.class_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
        account_evidence_legacy.sql) cat <<'CUBRID_SQL'
-- KISA CIIP 2026 CUBRID 10.2 and 11.0 account evidence for D-01, D-02, D-04, and D-18.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

-- Use derived tables because CUBRID 10.0 does not support WITH.
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.class_name = a.class_name
        AND c.is_system_class = 'YES'
  );
CUBRID_SQL
            ;;
esac > "$work_dir/$query"
if [[ -t 0 ]]; then
    # CSQL can prompt on the terminal only when file input is not selected.
    cubrid_query "$snapshot" "${client[@]}" -c "$(<"$work_dir/$query")" "$database"
else
    command_read "$work_dir/$query"
    cubrid_query "$snapshot" "${client[@]}" -i "$work_dir/$query" "$database"
fi
if ! cubrid_valid_account_rows "$snapshot" ""; then
    echo "CUBRID account evidence validation failed. Review required tools, file readability, client output and catalog privileges." >&2
    exit 1
fi
printf 'CIIP-CUBRID\tTARGET\t%s\n' "$database"
cat "$snapshot"
)

dbms_fields() {
    case "$1" in
        D-01|D-18) echo ACCOUNT_EVIDENCE ;;
        D-02) echo ACCOUNT_EVIDENCE APPROVED_ACCOUNTS ;;
        D-04) echo ACCOUNT_EVIDENCE APPROVED_DBA_ACCOUNTS ;;
        D-25) echo APPROVED_BUILD ;;
    esac
}

dbms_requires_document() { [[ "$1" != ACCOUNT_EVIDENCE ]]; }

dbms_input_guide() {
    if [[ "$2" == ACCOUNT_EVIDENCE ]]; then
        printf '승인된 카탈로그 계정으로 bash D01_check.sh --collect-account-evidence %s catalog_user 를 실행하고 전체 TSV를 입력하세요.\n' "$DBMS_TARGET"
    else
        printf '기관 기록에서 검토한 파일을 입력하세요. 첫 행은 CIIP-CUBRID<TAB>TARGET<TAB>%s, 나머지는 계정명 또는 승인 빌드입니다.\n' "$DBMS_TARGET"
    fi
}

dbms_extract() {
    if [[ "$1" == ACCOUNT_EVIDENCE ]]; then
        cubrid_valid_account_rows "$2" "$DBMS_TARGET" && cat "$2"
        return
    fi
    LC_ALL=C awk -F '\t' -v target="$DBMS_TARGET" -v field="$1" '
        { sub(/\r$/, "") }
        /^[[:blank:]]*ERROR:/ { bad=1 }
        $1 == "CIIP-CUBRID" {
            seen++
            if (NF != 3 || $2 != "TARGET" || ("db:" $3) != ("db:" target)) bad=1
            if (field != "ACCOUNT_EVIDENCE") next
        }
        { print }
        END { if (seen != 1 || bad) exit 1 }
    ' "$2"
}

dbms_auto_catalog() {
    ciip_run_item cubrid_batch_accounts "$@"
}

cubrid_batch_accounts() (
    local directory="$1" account="${CIIP_CUBRID_CATALOG_USER:-}" id needed=0
    shift
    for id in "$@"; do case "$id" in D-01|D-02|D-04|D-18) needed=1 ;; esac; done
    (( needed )) || return 0
    [[ -n "$DBMS_TARGET" && "$account" =~ ^[A-Za-z0-9_][A-Za-z0-9_]*$ &&
       -z "${CIIP_CUBRID_ACCOUNT_EVIDENCE:-}" && ! -e "$directory/tried-csql" ]] || return 0
    case "$DBMS_TARGET" in *@*) [[ "$DBMS_TARGET" == *@localhost || "$DBMS_TARGET" == *@127.0.0.1 ]] || return 0 ;; esac
    command -v csql >/dev/null || return 0
    : > "$directory/tried-csql"
    ulimit -f 16384 || return 1
    : > "$directory/source-ACCOUNT_EVIDENCE"
    local rc=0
    export CIIP_CUBRID_QUERY_LOG="$directory/csql.log"
    : > "$CIIP_CUBRID_QUERY_LOG.ok" || { command_log_failed; return 125; }
    if bash "$SCRIPT_DIR/D01_check.sh" --collect-account-evidence \
        "$DBMS_TARGET" "$account" </dev/null > "$directory/csql-output" 2>/dev/null; then
        mv "$directory/csql-output" "$directory/ACCOUNT_EVIDENCE"
    else
        rc=$?
        rm -f -- "$directory/csql-output"
    fi
    if [[ ! -f "$CIIP_CUBRID_QUERY_LOG.ok" ]]; then command_log_failed; return 125; fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -s "$CIIP_CUBRID_QUERY_LOG.text" ]]; then
        cat -- "$CIIP_CUBRID_QUERY_LOG" >> "$CIIP_COMMAND_LOG"
        cat -- "$CIIP_CUBRID_QUERY_LOG.text" >> "$CIIP_COMMAND_LOG.text"
        : > "$CIIP_COMMAND_LOG.raw"
    fi
    if [[ -s "$CIIP_CUBRID_QUERY_LOG.pending" ]]; then
        command_raw "$(<"$CIIP_CUBRID_QUERY_LOG.pending")" "$CIIP_CUBRID_QUERY_LOG.output" "$rc"
    fi
)

cubrid_process_note() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    printf -- '- cub_server PID %s: %s\n' "${1##*/}" "$2" >> "$CIIP_COMMAND_LOG.process" || :
}

cubrid_process_facts() {
    [[ -n "${CIIP_COMMAND_LOG:-}" && -s "$CIIP_COMMAND_LOG.process" ]] || return 0
    evidence+="${evidence:+$'\n'}$(awk '!seen[$0]++' "$CIIP_COMMAND_LOG.process")"
    # D-07은 실행 경로와 DB 이름만 확인한다.
    [[ "$ITEM_ID" != D-07 ]] || return 0
    local pid
    while IFS= read -r pid; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        if [[ -f "$CIIP_COMMAND_LOG.ref.complete.$pid" && -f "$CIIP_COMMAND_LOG.ref.raw" ]]; then
            evidence+=$'\n'"- PID $pid 실행 인자와 환경변수: 원본 출력에 전체 표시"
        else
            evidence+=$'\n'"- PID $pid 실행 인자와 환경변수: 전체 기록 확인 불가"
        fi
    done < <(awk '!seen[$4]++ {sub(/:$/, "", $4); print $4}' "$CIIP_COMMAND_LOG.process")
}

# 설치 확인은 명령 치환 안에서 실행된다. 기록의 성공 여부도 같은 참고 로그에 남긴다.
cubrid_process_reference() {
    local directory="$1" part complete=1
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] && ciip_reference_begin || return 0
    for part in cmdline environ; do
        if [[ ! -f "$directory/$part" || ! -r "$directory/$part" ]] ||
           ! command_exec LC_ALL=C tr '\000' '\n' 2>/dev/null < "$directory/$part" >/dev/null; then
            complete=0
        fi
    done
    if (( complete )); then : > "$CIIP_COMMAND_LOG.complete.${directory##*/}" || :; fi
    ciip_reference_end
}

# Under QEMU user emulation /proc/PID/exe identifies the interpreter. Match
# the guest image's first file mapping to its path, device and inode instead.
cubrid_mapped_binary() {
    local directory=$1 binary=$2 interpreter=$3
    case "$interpreter" in
        /usr/bin/qemu-*|/run/rosetta/rosetta) ;;
        *) return 1 ;;
    esac
    # Docker may register the host interpreter without installing it in the guest.
    local interpreter_owner interpreter_mode
    read -r interpreter_owner interpreter_mode < <(command_value stat -Lc '%u %a' "$directory/exe" 2>/dev/null) || return 1
    [[ "$interpreter_owner" == 0 && "$interpreter_mode" =~ ^[0-7]{3,4}$ ]] &&
        (( (8#$interpreter_mode & 0022) == 0 )) || return 1
    cubrid_mapping_matches "$directory" "$binary"
}

cubrid_mapping_matches() {
    local directory=$1 binary=$2 device inode identity
    read -r device inode < <(command_value stat -Lc '%d %i' -- "$binary" 2>/dev/null) || return 1
    [[ "$device" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ ]] || return 1
    # Linux dev_t encoding, formatted like the device field in /proc/PID/maps.
    printf -v identity '%02x:%02x' "$(( ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000) ))" \
        "$(( (device & 0xff) | ((device >> 12) & 0xffffff00) ))"
    command_exec LC_ALL=C awk -v device="$identity" -v inode="$inode" -v binary="$binary" '
        $2 ~ /^r/ && $3 ~ /^0+$/ && $4 == device && ("i" $5) == ("i" inode) {
            for (i=1; i<=5; i++) sub(/^[^[:space:]]+[[:space:]]+/, "")
            if ($0 == binary) found=1
        }
        END { exit !found }
    ' "$directory/maps" 2>/dev/null
}

cubrid_installation_pid() {
    local home=$1 target=$2 database=${2%%@*} host=${2#*@} binary directory name argument
    local before after process_home interpreter found='' names='|' image previous last index
    [[ "$home" == /* && "$home" != / ]] || return 1
    [[ -z "$target" || ( -n "$DBMS_TARGET" && "$target" == "$DBMS_TARGET" ) ]] || return 1
    if [[ "$target" == *@* && "$host" != localhost && "$host" != 127.0.0.1 && "$host" != "$(command_exec uname -n)" ]]; then return 1; fi
    binary="$(command_exec realpath "$home/bin/cub_server" 2>/dev/null)" && [[ -f "$binary" ]] || return 1
    for directory in /proc/[0-9]*; do
        { IFS= read -r name < "$directory/comm"; } 2>/dev/null || continue
        [[ "$name" == cub_server ]] || continue
        before=$(command_value awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" =~ ^[0-9]+$ ]] || continue
        cubrid_process_reference "$directory"
        previous='' last='' image='' index=0
        while IFS= read -r -d '' argument; do
            if (( index == 1 )); then image=$argument; fi
            previous=$last; last=$argument; index=$((index + 1))
        done 2>/dev/null < "$directory/cmdline" || {
            cubrid_process_note "$directory" "확인 불가 (실행 인자 읽기 실패)"; return 1
        }
        if [[ -n "$target" ]]; then
            [[ "${previous##*/}" == cub_server && "$last" == "$database" ]] || {
                cubrid_process_note "$directory" "확인 불가 (대상명 불일치)"; continue
            }
        else
            [[ "${previous##*/}" == cub_server && "$last" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || {
                cubrid_process_note "$directory" "확인 불가 (실행 인자 형식 불일치)"; return 1
            }
        fi
        [[ "$names" != *"|$last|"* ]] || { cubrid_process_note "$directory" "확인 불가 (대상명 중복)"; return 1; }
        names+="$last|"
        process_home=''
        while IFS= read -r -d '' argument; do
            if [[ "$argument" == CUBRID=* ]]; then
                [[ -z "$process_home" ]] || { cubrid_process_note "$directory" "확인 불가 (CUBRID 중복)"; return 1; }
                process_home=${argument#CUBRID=}
            fi
        done 2>/dev/null < "$directory/environ" || {
            cubrid_process_note "$directory" "확인 불가 (환경변수 읽기 실패)"; return 1
        }
        [[ "$process_home" == /* && "$directory/root$process_home" -ef "$home" ]] || {
            cubrid_process_note "$directory" "확인 불가 (설치 경로 불일치)"; return 1
        }
        if [[ ! "$directory/exe" -ef "$binary" ]]; then
            interpreter=$(command_value readlink "$directory/exe" 2>/dev/null) || {
                cubrid_process_note "$directory" "확인 불가 (실행 파일 읽기 실패)"; return 1
            }
            [[ "$image" == /* && "$directory/root$image" -ef "$binary" ]] || {
                cubrid_process_note "$directory" "확인 불가 (실행 파일 불일치)"; return 1
            }
            cubrid_mapped_binary "$directory" "$binary" "$interpreter" || {
                cubrid_process_note "$directory" "확인 불가 (실행 파일 매핑 미확인)"; return 1
            }
        fi
        after=$(command_value awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" == "$after" ]] || { cubrid_process_note "$directory" "확인 불가 (프로세스 변경)"; return 1; }
        cubrid_process_note "$directory" "실행 파일 $binary, DB $last, CUBRID=$process_home"
        found="${found:+$found$'\n'}${directory##*/}"
    done
    [[ -n "$found" ]] && printf '%s\n' "$found"
}
