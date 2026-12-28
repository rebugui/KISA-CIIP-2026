#!/bin/bash
DBMS_PRODUCT=CUBRID
DBMS_TARGET_VAR=CIIP_CUBRID_EVIDENCE_TARGET
DBMS_TARGET_PATTERN='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
source "$SCRIPT_DIR/lib/dbms_review.sh" || return 1
source "$SCRIPT_DIR/lib/bounded_check.sh" || return 1
[[ "${1:-}" == --* ]] || ! type command_log_start >/dev/null 2>&1 || command_log_start

# Only callers' fixed command names are reported, never client stderr or SQL data.
cubrid_require_tools() {
    local tool
    for tool in "$@"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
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
        if (target != "") exit (invalid || headers != 1)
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
trap 'rm -rf -- "$work_dir"' EXIT
catalog="$work_dir/catalog"
"${client[@]}" -c "SELECT attr_name FROM db_attribute WHERE class_name = 'db_auth';" "$database" > "$catalog" || return 1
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
    "${client[@]}" -c "$(<"$work_dir/$query")" "$database" > "$snapshot"
else
    "${client[@]}" -i "$work_dir/$query" "$database" > "$snapshot"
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
        ! type command_ran >/dev/null 2>&1 || command_ran "제출 증적 읽기: $2"
        cubrid_valid_account_rows "$2" "$DBMS_TARGET" && cat "$2"
        return
    fi
    ! type command_ran >/dev/null 2>&1 || command_ran "제출 증적 읽기: $2"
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

dbms_auto_catalog() (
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
    ! type command_ran >/dev/null 2>&1 || command_ran "csql -C -r -u $account -t -N $DBMS_TARGET (계정 증적 조회 SQL)"
    dbms_note_source "$directory/source-ACCOUNT_EVIDENCE" "csql -C -r -u $account -t -N $DBMS_TARGET (계정 증적 조회 SQL)"
    if ciip_bounded_check 30 bash "$SCRIPT_DIR/D01_check.sh" --collect-account-evidence \
        "$DBMS_TARGET" "$account" </dev/null > "$directory/csql-output" 2>/dev/null; then
        mv "$directory/csql-output" "$directory/ACCOUNT_EVIDENCE"
    else
        rm -f -- "$directory/csql-output"
    fi
)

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
    ! type command_ran >/dev/null 2>&1 || command_ran "stat -Lc '%u %a' $directory/exe"
    read -r interpreter_owner interpreter_mode < <(stat -Lc '%u %a' "$directory/exe" 2>/dev/null) || return 1
    [[ "$interpreter_owner" == 0 && "$interpreter_mode" =~ ^[0-7]{3,4}$ ]] &&
        (( (8#$interpreter_mode & 0022) == 0 )) || return 1
    cubrid_mapping_matches "$directory" "$binary"
}

cubrid_mapping_matches() {
    local directory=$1 binary=$2 device inode identity
    read -r device inode < <(stat -Lc '%d %i' -- "$binary" 2>/dev/null) || return 1
    [[ "$device" =~ ^[0-9]+$ && "$inode" =~ ^[0-9]+$ ]] || return 1
    # Linux dev_t encoding, formatted like the device field in /proc/PID/maps.
    printf -v identity '%02x:%02x' "$(( ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000) ))" \
        "$(( (device & 0xff) | ((device >> 12) & 0xffffff00) ))"
    LC_ALL=C awk -v device="$identity" -v inode="$inode" -v binary="$binary" '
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
    if [[ "$target" == *@* && "$host" != localhost && "$host" != 127.0.0.1 && "$host" != "$(uname -n)" ]]; then return 1; fi
    binary="$(! type command_ran >/dev/null 2>&1 || command_ran "realpath $home/bin/cub_server"; realpath "$home/bin/cub_server" 2>/dev/null)" && [[ -f "$binary" ]] || return 1
    ! type command_ran >/dev/null 2>&1 || command_ran "/proc/*/comm 읽기 (cub_server 프로세스 탐색)"
    for directory in /proc/[0-9]*; do
        { IFS= read -r name < "$directory/comm"; } 2>/dev/null || continue
        [[ "$name" == cub_server ]] || continue
        ! type command_ran >/dev/null 2>&1 || command_ran "$directory/stat, $directory/cmdline 읽기"
        before=$(awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" =~ ^[0-9]+$ ]] || continue
        previous='' last='' image='' index=0
        while IFS= read -r -d '' argument; do
            if (( index == 1 )); then image=$argument; fi
            previous=$last; last=$argument; index=$((index + 1))
        done 2>/dev/null < "$directory/cmdline" || return 1
        if [[ -n "$target" ]]; then
            [[ "${previous##*/}" == cub_server && "$last" == "$database" ]] || continue
        else
            [[ "${previous##*/}" == cub_server && "$last" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || return 1
        fi
        [[ "$names" != *"|$last|"* ]] || return 1
        names+="$last|"
        ! type command_ran >/dev/null 2>&1 || command_ran "$directory/environ 읽기"
        process_home=''
        while IFS= read -r -d '' argument; do
            if [[ "$argument" == CUBRID=* ]]; then
                [[ -z "$process_home" ]] || return 1
                process_home=${argument#CUBRID=}
            fi
        done 2>/dev/null < "$directory/environ" || return 1
        [[ "$process_home" == /* && "$directory/root$process_home" -ef "$home" ]] || return 1
        if [[ ! "$directory/exe" -ef "$binary" ]]; then
            ! type command_ran >/dev/null 2>&1 || command_ran "readlink $directory/exe"
            interpreter=$(readlink "$directory/exe" 2>/dev/null) || return 1
            [[ "$image" == /* && "$directory/root$image" -ef "$binary" ]] || return 1
            cubrid_mapped_binary "$directory" "$binary" "$interpreter" || return 1
        fi
        after=$(awk '$2 == "(cub_server)" && $3 !~ /^[ZX]$/ {print $22}' "$directory/stat" 2>/dev/null)
        [[ "$before" == "$after" ]] || return 1
        found="${found:+$found$'\n'}${directory##*/}"
    done
    [[ -n "$found" ]] && printf '%s\n' "$found"
}
