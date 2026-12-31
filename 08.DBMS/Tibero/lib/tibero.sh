#!/bin/bash
DBMS_PRODUCT=TIBERO
DBMS_TARGET_VAR=CIIP_TIBERO_TARGET
DBMS_TARGET_PATTERN='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,79}$'
source "$SCRIPT_DIR/lib/dbms_review.sh" || return 1
source "$SCRIPT_DIR/lib/inventory_display.sh" || return 1

dbms_fields() {
    case "$1" in
        D-01) echo DEFAULT_ACCOUNT_EVIDENCE ;;
        D-02) echo ACCOUNT_EVIDENCE APPROVED_ACCOUNTS ;;
        D-03) echo PASSWORD_POLICY_EVIDENCE PASSWORD_POLICY_MAX_DAYS PASSWORD_POLICY_APPROVED_FUNCTIONS ;;
        D-04) echo GRANT_EVIDENCE APPROVED_GRANTS ;;
        D-05) echo PASSWORD_REUSE_EVIDENCE ;;
        D-06) echo ACCOUNT_EVIDENCE ACCOUNT_USAGE_EVIDENCE ;;
        D-08) echo PASSWORD_HASH_EVIDENCE ;;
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

dbms_requires_document() {
    case "$1" in
        APPROVED_*|*_APPROVED_*|ACCOUNT_USAGE_EVIDENCE|PASSWORD_POLICY_MAX_DAYS|DEFAULT_ACCOUNT_EVIDENCE|SYSTEM_TABLE_ACCESS_EVIDENCE|AUDIT_ACCESS_EVIDENCE|AUDIT_POLICY_EVIDENCE) return 0 ;;
        *) return 1 ;;
    esac
}

# 제출 행에는 넣지 않고 담당자가 같은 세션에서 별도로 대조할 SQL이다.
tibero_reference_sql() {
    case "$1" in
        D-01) echo "지원 버전에서 SELECT USERNAME, PASSWORD_CHANGE_DATE FROM DBA_USERS WHERE USERNAME IN ('SYS','SYSCAT','OUTLN','TIBERO');" ;;
        D-02) echo "SELECT USERNAME, PROFILE, ACCOUNT_STATUS FROM DBA_USERS ORDER BY PROFILE, USERNAME;" ;;
        D-03) echo "기관이 만료 유예를 제한할 때 SELECT PROFILE, \"LIMIT\" FROM DBA_PROFILES WHERE RESOURCE_NAME='PASSWORD_GRACE_TIME';" ;;
        D-05) echo "SELECT u.PROFILE, p.RESOURCE_NAME, p.\"LIMIT\", COUNT(*) FROM DBA_USERS u JOIN DBA_PROFILES p ON u.PROFILE=p.PROFILE WHERE p.RESOURCE_NAME IN ('PASSWORD_REUSE_TIME','PASSWORD_REUSE_MAX') GROUP BY u.PROFILE,p.RESOURCE_NAME,p.\"LIMIT\"; DEFAULT 상속 및 예외 계정은 SELECT USERNAME, PROFILE FROM DBA_USERS WHERE PROFILE <> 'DEFAULT' ORDER BY PROFILE;" ;;
        D-09) echo "SELECT u.USERNAME, u.PROFILE, p.RESOURCE_NAME, p.\"LIMIT\" FROM DBA_USERS u JOIN DBA_PROFILES p ON p.PROFILE=u.PROFILE WHERE p.RESOURCE_NAME IN ('FAILED_LOGIN_ATTEMPTS','PASSWORD_LOCK_TIME') ORDER BY u.PROFILE,u.USERNAME;" ;;
        D-10) echo "SELECT NAME, VALUE FROM V\$PARAMETERS WHERE NAME IN ('LSNR_INVITED_IP','LSNR_INVITED_IP_FILE','LSNR_DENIED_IP','LSNR_DENIED_IP_FILE');" ;;
        D-11) echo "승인 목록과 대조: SELECT GRANTEE, PRIVILEGE, OWNER, TABLE_NAME FROM DBA_TAB_PRIVS p WHERE EXISTS (SELECT 1 FROM DBA_OBJECTS o WHERE o.OWNER=p.OWNER AND o.OBJECT_NAME=p.TABLE_NAME AND o.OBJECT_TYPE IN ('TABLE','VIEW')) AND (OWNER='SYS' OR TABLE_NAME LIKE 'DBA!_%' ESCAPE '!') AND GRANTEE NOT IN ('SYS','SYSTEM','DBA') AND PRIVILEGE <> 'EXECUTE' ORDER BY GRANTEE;" ;;
        D-18)
            if [[ "${2:-}" != *"전체 점검 대상 권한: 0건"* ]]; then
                echo "SELECT GRANTED_ROLE FROM DBA_ROLE_PRIVS WHERE GRANTEE='PUBLIC' AND GRANTED_ROLE <> 'DBA';"
            fi ;;
        D-26) echo "SELECT NAME, VALUE FROM VT_PARAMETER WHERE NAME IN ('AUDIT_TRAIL','AUDIT_SYS_OPERATIONS');" ;;
    esac
}

dbms_input_guide() {
    if dbms_requires_document "$2"; then
        printf '%s\n' "같은 인스턴스의 원본 증적 파일에 CIIP:TARGET:$DBMS_TARGET:END 행을 포함하세요."
    fi
    if [[ "$1" != D-17 && ! "$2" =~ APPROVED|MAX_DAYS|USAGE ]]; then
        printf '%s\n' "같은 승인 세션에서 대상 인스턴스 확인과 아래 읽기 전용 조회를 실행하세요."
        printf '%s\n' "SELECT 'CIIP:TARGET:' || TRIM(INSTANCE_NAME) || ':END' FROM V\$INSTANCE;"
        bash "$SCRIPT_DIR/${1//-/}_check.sh" --print-sql
        local tb_guide
        if tb_guide=$(tibero_reference_sql "$1") && [[ -n "$tb_guide" ]]; then
            printf '%s\n' "-- 참고 조회(제출 자료와 별도): $tb_guide"
        fi
    fi
}

dbms_extract() {
    [[ -n "$DBMS_TARGET" ]] || return 1
    LC_ALL=C iconv -f UTF-8 -t UTF-8 < "$2" >/dev/null 2>&1 &&
        LC_ALL=C tr -d '\000' < "$2" | cmp -s - "$2" || return 1
    CIIP_MARKER="CIIP:TARGET:$DBMS_TARGET:END" LC_ALL=C awk '
        BEGIN { marker=ENVIRON["CIIP_MARKER"] }
        NR == 1 { sub(/^\357\273\277/, "") }
        { sub(/\r$/, ""); line=$0; sub(/^[[:blank:]]+/, "", line); sub(/[[:blank:]]+$/, "", line) }
        line ~ /^(TB[RS]-[0-9]+|\[ERR-[[:xdigit:]]+\]|ERROR:)/ { bad=1 }
        line ~ /^CIIP:TARGET:/ { seen++; if (line != marker) bad=1; next }
        { print }
        END { if (seen != 1 || bad) exit 1 }
    ' "$2"
}

tibero_reject_field() {
    local name="tibero_rejected_$1"
    printf -v "$name" '%s' 1
    export "$name"
}

# A target selected during the interview cannot inherit an unscoped legacy file.
dbms_validate_target_inputs() {
    local id field var path
    for id in "$@"; do
        for field in $(dbms_fields "$id"); do
            var="CIIP_TIBERO_$field"
            path="${!var:-}"
            [[ -n "$path" ]] || continue
            if [[ ! -f "$path" || -L "$path" || ! -r "$path" ]] ||
               ! dbms_extract "$field" "$path" >/dev/null; then
                unset "$var"
                tibero_reject_field "$field"
            fi
        done
    done
}

# Read already exported views from the authorized session before asking the DBA.
dbms_auto_catalog() {
    local workspace="$1" directory="${CIIP_TIBERO_EXPORT_DIR:-}" id field input var
    shift
    [[ -n "$DBMS_TARGET" && -d "$directory" && ! -L "$directory" ]] || return 0
    for id in "$@"; do
        for field in $(dbms_fields "$id"); do
            var="CIIP_TIBERO_$field"
            input="$directory/$field"
            [[ -z "${!var:-}" && ! -e "$workspace/$field" && -f "$input" && ! -L "$input" && -r "$input" ]] || continue
            dbms_submission "$input"
            ! type dbms_note_source >/dev/null 2>&1 || dbms_note_source "$workspace/source-$field" "DBA 제출 자료 읽기: $input"
            if (ulimit -f 16384; cp -P -- "$input" "$workspace/source") 2>/dev/null &&
               [[ -f "$workspace/source" && ! -L "$workspace/source" ]] &&
               dbms_extract "$field" "$workspace/source" > "$workspace/parsed"; then
                mv "$workspace/parsed" "$workspace/$field"
            else
                tibero_reject_field "$field"
            fi
            rm -f -- "$workspace/source" "$workspace/parsed"
        done
    done
}

# The batch collector passes its validated files to separate item processes.
# Restore the target row so each child applies the ordinary submission checks.
dbms_record_approval() {
    [[ "${tibero_batch_collector:-}" == 1 && -n "${workspace:-}" ]] || return 0
    local var="CIIP_TIBERO_$1" path="$workspace/$1"
    [[ -f "$path" ]] || return 0
    if [[ ! -f "$path.scoped" ]]; then
        { printf 'CIIP:TARGET:%s:END\n' "$DBMS_TARGET"; cat "$path"; } > "$path.scoped" || return 1
    fi
    printf -v "$var" '%s' "$path.scoped"
}

# Tag every archived item with the same database used for its review.
dbms_capture() {
    CIIP_REPORT_INSTANCE="$DBMS_TARGET"
    dbms_record=("$@")
    if [[ "$4" == MANUAL ]]; then
        local field flag rejected=""
        for field in $(dbms_fields "$1"); do
            flag="tibero_rejected_$field"
            if [[ "${!flag:-}" == 1 ]]; then rejected+="${rejected:+, }$field"; fi
        done
        if [[ -n "$rejected" ]]; then
            dbms_record[4]+=" 최초 제출에서 제외한 자료($rejected). 대상 표식과 조회 오류를 확인하고 증적을 다시 수집하세요."
        fi
    fi
}

# Keep the published schema check when writing historical individual reports.
save_json_result() (
    local path record
    record=$(generate_json_content "$@") || return 1
    if is_runall_mode; then printf '%s\n' "$record"; return; fi
    source "$SCRIPT_DIR/lib/inspection_json.sh" || return 1
    path=$(create_result_file_path "$1") || return 1
    write_inspection_json "${path}.json" "$1" "$record" || return 1
    printf '%s.json\n' "$path"
)

tibero_inventory_counts() {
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
                if (prefix ~ /^CIIP:(D11|D17|D20):/) exempt["SYS"]=exempt["SYSTEM"]=1
                if (prefix == "CIIP:D11:") exempt["DBA"]=1
                if (prefix == "CIIP:D20:") exempt["PUBLIC"]=1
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
                observed++
                if (prefix=="CIIP:D21:") direct[observed]=$0
                if (prefix == "CIIP:D21:" && $0 == "PUBLIC") {
                    public_grants++
                    if (policy_available && !(key in approved)) excess++
                } else if ($0 in exempt) {
                    next
                } else if ((policy_available && !(key in approved)) || (anchor == "" && $0 == "PUBLIC")) {
                    excess++
                    missing[excess]=$0
                }
                next
            }
            { invalid=1 }
            END {
                if (invalid || count_seen != 1 || inventory_size != observed || (!policy_available && observed && !public_grants && prefix != "CIIP:D21:")) exit 1
                if (needs_approval && policy_available && !policy_rows) exit 1
                required_count=split(anchor, required, "\n")
                for (i=1; i<=required_count; i++) {
                    if (!(("account:" required[i]) in seen)) exit 1
                }
                print observed+0, excess+0, public_grants+0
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

# A source marker is meaningful only when compared with a named inspection.
tibero_run() (
    local field var path scratch=""
    ! type command_log_start >/dev/null 2>&1 || command_log_start
    dbms_target
    for field in $(dbms_fields "$ITEM_ID"); do
        var="CIIP_TIBERO_$field"
        path="${!var:-}"
        [[ -n "$path" ]] || continue
        unset "$var"
        if [[ -z "$DBMS_TARGET" && -f "$path" && ! -L "$path" && -r "$path" ]] &&
           ! is_runall_mode && LC_ALL=C grep -q 'CIIP:TARGET:' "$path"; then
            dbms_ask_target "$ITEM_ID"
            if [[ -z "$DBMS_TARGET" ]]; then dbms_ask_target() { :; }; fi
        fi
        if [[ -z "$DBMS_TARGET" || ! -f "$path" || -L "$path" || ! -r "$path" ]]; then
            tibero_reject_field "$field"
            continue
        fi
        if [[ -z "$scratch" ]]; then
            umask 077
            scratch=$(mktemp -d) || return 1
            trap "$(printf 'command_log_clear; rm -rf -- %q' "$scratch")" EXIT
        fi
        [[ -f "${path%/*}/source-$field" ]] || dbms_submission "$path"
        if (ulimit -f 16384; dbms_extract "$field" "$path" > "$scratch/$field") 2>/dev/null; then
            if [[ "$field" == PASSWORD_POLICY_MAX_DAYS ]]; then
                if [[ "$(awk 'END {print NR}' "$scratch/$field")" != 1 ]] ||
                   ! IFS= read -r "$var" < "$scratch/$field"; then
                    tibero_reject_field "$field"
                    unset "$var"
                fi
            else
                printf -v "$var" '%s' "$scratch/$field"
            fi
        else
            tibero_reject_field "$field"
        fi
    done
    dbms_run "$@"
)
