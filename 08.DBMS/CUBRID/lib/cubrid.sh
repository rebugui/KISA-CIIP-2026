#!/bin/bash
DBMS_PRODUCT=CUBRID
DBMS_TARGET_VAR=CIIP_CUBRID_EVIDENCE_TARGET
DBMS_TARGET_PATTERN='^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$'
source "$SCRIPT_DIR/lib/dbms_review.sh" || return 1

collect_account_evidence() (
umask 077

database="${1:-}"
account="${2:-dba}"
if [[ $# -lt 1 || $# -gt 2 || ! "$database" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$ ||
      ! "$account" =~ ^[A-Za-z0-9_][A-Za-z0-9_]*$ ]]; then
    echo "Usage: bash ${0##*/} --collect-account-evidence database[@host] [catalog_user]" >&2
    exit 2
fi

client=(csql -C -r -u "$account" -t -N)
catalog=$("${client[@]}" -c "SELECT attr_name FROM db_attribute WHERE class_name = 'db_auth';" "$database")
if ! LC_ALL=C awk '
    /^[[:space:]]*$/ { next }
    !/^[A-Za-z_][A-Za-z0-9_]*$/ || seen[$0]++ { exit 1 }
' <<< "$catalog"; then
    echo "Malformed CUBRID authorization catalog output." >&2
    exit 1
fi
if grep -qx object_name <<< "$catalog" && grep -qx object_type <<< "$catalog" &&
   grep -qx owner_name <<< "$catalog"; then
    query=account_evidence.sql
elif grep -qx class_name <<< "$catalog"; then
    if grep -qx owner_name <<< "$catalog"; then
        query=account_evidence_11_2.sql
    else
        query=account_evidence_legacy.sql
    fi
else
    echo "Could not determine the CUBRID authorization catalog layout." >&2
    exit 1
fi

work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT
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
if ! awk -F '\t' '
    /^[[:space:]]*$/ { next }
    NF != 3 || $2 == "" { invalid++; next }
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
        if (!restricted_role && public_dba_role != ("PUBLIC" in seen_administrators)) invalid++
        for (admin in seen_administrators)
            if (!(admin in seen_inventory)) invalid++
        exit !(invalid == 0 && accounts == 2 && inventory_count_rows == 1 && inventory == expected &&
               seen_inventory["DBA"] && seen_inventory["PUBLIC"] &&
               admin_count_rows == 1 && administrators == expected_admins && seen_administrators["DBA"] &&
               roles == 1 && grants == 1 && restricted_role == restricted_grants)
    }
' "$snapshot"; then
    echo "Incomplete CUBRID account evidence. Review the client output and catalog privileges." >&2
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
    set -m
    (set +m; ulimit -f 16384; collect_account_evidence "$DBMS_TARGET" "$account") </dev/null > "$directory/csql-output" 2>/dev/null &
    local child=$! timer status=0
    (set +m; sleep 30 && kill -KILL -- "-$child" 2>/dev/null) &
    timer=$!
    wait "$child" 2>/dev/null || status=$?
    kill -- "-$timer" 2>/dev/null || :
    wait "$timer" 2>/dev/null || :
    if (( status == 0 )); then mv "$directory/csql-output" "$directory/ACCOUNT_EVIDENCE"; fi
)
