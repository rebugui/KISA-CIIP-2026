#!/bin/bash
set -euo pipefail
umask 077

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
database="${1:-}"
account="${2:-dba}"
if [[ $# -lt 1 || $# -gt 2 || ! "$database" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*(@[A-Za-z0-9_.-]+)?$ ||
      ! "$account" =~ ^[A-Za-z0-9_][A-Za-z0-9_]*$ ]]; then
    echo "Usage: bash collect_account_evidence.sh database[@host] [catalog_user]" >&2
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

snapshot=$(mktemp)
trap 'rm -f -- "$snapshot"' EXIT
if [[ -t 0 ]]; then
    # CSQL can prompt on the terminal only when file input is not selected.
    "${client[@]}" -c "$(<"$script_dir/$query")" "$database" > "$snapshot"
else
    "${client[@]}" -i "$script_dir/$query" "$database" > "$snapshot"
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
