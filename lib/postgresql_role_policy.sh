#!/bin/bash
# Read-only PostgreSQL catalog inventory against an operator-approved role list.

diagnose_postgresql_role_policy() {
    local policy_variable="$1" policy_file="$2" role_label="$3" inventory="$4"
    local database="${5:-postgres}"
    local allow_empty=0
    if [[ "$ITEM_ID" == D-20 ]]; then allow_empty=1; fi
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}"

    # FR-022: Check required tools
    if ! check_postgresql_tools; then
        handle_missing_tools "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi


    local diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""

    # Initialize PostgreSQL connection variables
    init_postgresql_vars

    # PostgreSQL 서비스 확인
    if ! check_postgresql_service; then
        handle_dbms_not_running "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    # PostgreSQL 연결 시도 (FR-018)
    if ! prompt_postgresql_connection; then
        handle_dbms_connection_failed "postgresql" "${ITEM_ID}" "${ITEM_NAME}" \
            "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" \
            "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
        return 0
    fi

    local roles counts total excess
    local roles_query="SELECT CASE WHEN rolname IS NULL OR rolname ~ '[[:cntrl:]]' THEN '0:'
        ELSE '1:' || rolname END FROM (${inventory}) AS inventory ORDER BY rolname;"
    command_executed="psql (read-only role inventory)"
    inspection_summary="${role_label} 목록을 조회할 수 없습니다."
    if [[ ! "$database" =~ [[:cntrl:]] ]] &&
        roles=$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS}" psql -XAt -v ON_ERROR_STOP=1 \
            -h "${DB_HOST}" -p "${DB_PORT}" -U "${DB_ADMIN_USER}" \
            -c "$roles_query" 2>/dev/null); then
        inspection_summary="${policy_variable}에 한 줄에 하나씩 승인된 ${role_label} 목록을 지정하세요."
        if [[ -f "$policy_file" && -r "$policy_file" ]]; then
            if counts="$(awk -v allow_empty="$allow_empty" '
                FILENAME == ARGV[1] {
                    if ($0 == "" || $0 ~ /[[:cntrl:]]/) invalid=1
                    approved["1:" $0]=1
                    next
                }
                !NF && allow_empty { next }
                {
                    if ($0 !~ /^1:.+$/ || $0 ~ /[[:cntrl:]]/ || $0 in seen) invalid=1
                    seen[$0]=1
                    total++
                    if (!($0 in approved)) excess++
                }
                END {
                    if (invalid || (!total && !allow_empty)) exit 1
                    print total+0, excess+0
                }
            ' /dev/fd/3 - 3< "$policy_file" <<< "$roles")"; then
                read -r total excess <<< "$counts"
                command_result="${role_label} ${total}개, 승인 목록에 없는 역할 ${excess}개"
                if (( excess )); then
                    diagnosis_result="VULNERABLE"
                    status="취약"
                    inspection_summary="확인한 ${role_label} 중 일부가 승인 목록에 없습니다."
                else
                    diagnosis_result="GOOD"
                    status="양호"
                    inspection_summary="확인한 ${role_label}이 모두 승인 목록에 포함됩니다."
                fi
            else
                inspection_summary="조회 결과와 승인 목록의 형식을 확인하고 다시 점검하세요."
            fi
        fi
    fi

    if [[ "$ITEM_ID" == D-20 ]]; then
        inspection_summary+=" 선택한 데이터베이스의 판정입니다. 다른 데이터베이스는 해당 승인 목록으로 각각 점검하세요."
    fi

    save_dual_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    verify_result_saved "${ITEM_ID}"

    return 0
}
