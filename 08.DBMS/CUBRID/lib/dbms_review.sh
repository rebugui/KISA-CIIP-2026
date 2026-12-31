#!/bin/bash
source "$SCRIPT_DIR/lib/results.sh" || return 1
unset CIIP_SKIP_PREVIEW CIIP_INPUT_ENDED
CIIP_INPUT_ENDED=0

dbms_batch_log_clear() {
    command_log_clear
}

# Product libraries can start a log and reject the target before loading the runner.
if [[ "${0##*/}" == *_run_all.sh ]]; then
    unset CIIP_COMMAND_LOG
    trap 'dbms_batch_log_clear; ciip_tmp_cleanup' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi

dbms_target() {
    local target="${!DBMS_TARGET_VAR:-}"
    if [[ "$target" =~ $DBMS_TARGET_PATTERN && ${#target} -le 160 ]]; then
        DBMS_TARGET="$target"
        RESULT_DIR_BASE="results/by-database/$target"
    else
        DBMS_TARGET=""
    fi
}

dbms_ask_target() {
    local reply
    if [[ -z "$DBMS_TARGET" ]]; then
        printf 'DBA 자료를 입력할 대상 DB(%s)를 입력하세요. Enter 또는 EOF로 자료 입력을 생략합니다.\n' "$DBMS_TARGET_VAR" >&2 || :
        if ! ciip_read_input_line reply; then
            CIIP_INPUT_ENDED=1
        elif [[ "$reply" =~ $DBMS_TARGET_PATTERN && ${#reply} -le 160 ]]; then
            printf -v "$DBMS_TARGET_VAR" '%s' "$reply"
            export "$DBMS_TARGET_VAR"
            dbms_target
            if declare -F dbms_validate_target_inputs >/dev/null; then dbms_validate_target_inputs "$@"; fi
        fi
    fi
}

dbms_input_var() {
    printf 'CIIP_%s_%s' "$DBMS_PRODUCT" "$1"
}

# What the collecting process ran or read for a field; item processes replay it.
dbms_note_source() { printf '%s' "$2" | tr '\r\n\t' '   ' > "$1"; }

# Only a variable name and display-safe SQL belong here, never login data.
dbms_client_exec() {
    local name="$1" sql="$2" prefix="" suffix="" delimiter=SQL
    shift 2
    if [[ -n "$name" ]]; then prefix="$name=(비밀번호 생략) "; fi
    if [[ -n "$sql" ]]; then
        while [[ $'\n'"$sql"$'\n' == *$'\n'"$delimiter"$'\n'* ]]; do
            delimiter="CIIP_$delimiter"
        done
        suffix=" <<'$delimiter'"$'\n'"$sql"$'\n'"$delimiter"
    fi
    # 참고 조회가 있는 항목에서만 원래 종료 코드와 표준 출력을 그대로 넘긴다.
    # 오류 원문은 기록하지 않고 서버가 SQL을 처리했는지만 구분한다.
    if declare -F dbms_reference_track >/dev/null && dbms_reference_track && [[ "$1" != pg_isready ]]; then
        local ref_err ref_exit=0
        {
            ref_err=$(ciip_exec_with_display "$prefix" "$suffix" "$@" 2>&1 >&3 3>&-) || ref_exit=$?
        } 3>&1
        dbms_reference_connection "$ref_exit" "$ref_err" || :
        return "$ref_exit"
    fi
    ciip_exec_with_display "$prefix" "$suffix" "$@"
}

# Keep operator-provided material separate from commands, even in a subshell.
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

dbms_finish_log() {
    local field var line reason="DB 조회나 수집 명령을 실행하지 않음"
    [[ -n "${CIIP_COMMAND_LOG:-}" && -f "$CIIP_COMMAND_LOG" ]] || return 0
    while IFS= read -r line; do
        case "$line" in
            '') ;;
            'DBA 제출 자료 읽기: '*) dbms_submission "${line#*: }" ;;
            'DBA 조회 결과 붙여넣기 입력 읽기') dbms_submission 'DBA 조회 결과 붙여넣기' ;;
            *) command_ran "$line" ;;
        esac
    done <<< "${CIIP_RUNNER_SOURCE:-}"
    if [[ -s "$CIIP_COMMAND_LOG.reason" ]]; then
        reason=$(cat -- "$CIIP_COMMAND_LOG.reason")
    else
        command_none "$reason"
    fi
    for field in $(dbms_fields "${ITEM_ID:-}" 2>/dev/null || :); do
        [[ "$field" != CATALOG_* ]] || continue  # recorded where the catalog is read
        var=$(dbms_input_var "$field")
        dbms_used_material "$field" "$(dbms_material_source "${!var:-}")"
        var="CIIP_REJECTED_$field"
        dbms_used_material "$field: 대조하지 않은 자료" "${!var:-}"
    done
    # Also show a submitted file that was refused or belongs to no input field.
    # Tibero D-10 shows the submitted files itself.
    if [[ -s "$CIIP_COMMAND_LOG.submissions" && "${DBMS_PRODUCT:-}:${ITEM_ID:-}" != TIBERO:D-10 ]]; then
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

dbms_apply_input() {
    local field var
    for field in $(dbms_fields "$1"); do
        var=$(dbms_input_var "$field")
        if [[ -f "$2/source-$field" ]]; then
            CIIP_RUNNER_SOURCE="${CIIP_RUNNER_SOURCE:+$CIIP_RUNNER_SOURCE$'\n'}$(cat "$2/source-$field")"
            export CIIP_RUNNER_SOURCE
        fi
        if [[ -s "$2/$field" ]]; then
            if [[ "$field" == PASSWORD_POLICY_MAX_DAYS || "$field" == APPROVED_BUILD ||
                  "$field" == *_REVIEW || "$field" == PASSWORD_MAX_DAYS || "$field" == PASSWORD_MIN_* ||
                  "$field" == REQUIRED_LOG_STATEMENT || "$field" == AUDIT_TABLES ]]; then
                [[ "$(awk 'END {print NR}' "$2/$field")" == 1 ]] || continue
                IFS= read -r "$var" < "$2/$field" || continue
            else
                printf -v "$var" '%s' "$2/$field"
            fi
            export "$var"
            if declare -F dbms_record_approval >/dev/null; then dbms_record_approval "$field"; fi
        fi
    done
}

# Return a document path in the caller's line, or record explicitly selected free text.
dbms_document_input() {
    local id="$1" field="$2" directory="$3" CIIP_STATEMENT CIIP_INPUT_ENDED
    while :; do
        printf '%s\n' '첫 줄 Enter는 생략합니다. 승인 문서의 절대경로를 입력하거나, 진술을 남기려면 첫 줄에 진술만 입력하세요.' >&2 || :
        if ! ciip_read_input_line line; then : > "$directory/eof"; return 1; fi
        case "$line" in
            ''|.) return 1 ;;
            /*)
                if [[ -f "$line" && ! -L "$line" && -r "$line" ]]; then return 0; fi
                printf '%s\n' '읽을 수 있는 일반 파일의 절대경로로 같은 자료를 다시 입력하세요.' >&2 || :
                ;;
            진술)
                ciip_read_statement "[$id] $field — 승인 여부는 원본 문서로 확인합니다."
                if [[ -n "$CIIP_STATEMENT" ]]; then
                    printf '[%s] %s\n' "$field" "$CIIP_STATEMENT" >> "$directory/statement-$id"
                fi
                if (( CIIP_INPUT_ENDED )); then
                    : > "$directory/eof"
                    if [[ -n "$CIIP_STATEMENT" ]]; then : > "$directory/interrupted-$id"; fi
                fi
                return 1 ;;
            *)
                printf '%s\n' '이 입력은 승인 문서나 진술로 저장하지 않습니다. 한 줄에 . 을 쓴 뒤 같은 자료를 다시 입력하세요.' >&2 || :
                while ciip_read_input_line line; do [[ "$line" != "." ]] || break; done
                if [[ "$line" != "." ]]; then : > "$directory/eof"; return 1; fi
                ;;
        esac
    done
}

dbms_collect() {
    local id="$1" directory="$2" field var line bytes complete shown=0
    [[ -n "$DBMS_TARGET" ]] || return 0
    for field in $(dbms_fields "$id" "$directory" "${3:-}"); do
        var=$(dbms_input_var "$field")
        [[ -z "${!var:-}" && ! -f "$directory/$field" && ! -e "$directory/asked-$field" && ! -e "$directory/eof" ]] || continue
        : > "$directory/asked-$field"
        if (( ! shown && ! CIIP_INPUT_ENDED )); then
            shown=1
            printf '%s\n' '자료를 받기 전 결과입니다. 제출한 자료에 따라 바뀔 수 있습니다.' >&2 || :
            if [[ -f "$directory/auto-$id" ]]; then
                ciip_show_item < "$directory/auto-$id"
            else
                if [[ -n "${CIIP_COMMAND_LOG:-}" && ! -s "$CIIP_COMMAND_LOG.reason" ]]; then
                    command_none "DB 조회나 수집 명령을 실행하지 않음"
                fi
                ciip_preview_result "${dbms_record[@]}"
                CIIP_SKIP_PREVIEW=1
            fi
        fi
        printf '[%s] %s 자료 %s\n' "$id" "$DBMS_TARGET" "$field" >&2 || :
        dbms_input_guide "$id" "$field" >&2 || :
        if dbms_requires_document "$field"; then
            dbms_document_input "$id" "$field" "$directory" || continue
        else
            printf '%s\n' '첫 줄 Enter는 생략, 파일은 절대경로, 붙여넣기는 한 줄에 . 으로 마칩니다.' >&2 || :
            if ! ciip_read_input_line line; then : > "$directory/eof"; return 0; fi
            [[ -n "$line" && "$line" != "." ]] || continue
        fi
        if [[ "$line" == /* ]]; then
            [[ -f "$line" && ! -L "$line" && -r "$line" ]] || continue
            dbms_submission "$line"
            ! type dbms_note_source >/dev/null 2>&1 || dbms_note_source "$directory/source-$field" "DBA 제출 자료 읽기: $line"
            (ulimit -f 16384; cp -P -- "$line" "$directory/input") 2>/dev/null || {
                rm -f -- "$directory/input"; continue
            }
            [[ -f "$directory/input" && ! -L "$directory/input" ]] || {
                rm -f -- "$directory/input"; continue
            }
        else
            dbms_submission 'DBA 조회 결과 붙여넣기'
            ! type dbms_note_source >/dev/null 2>&1 || dbms_note_source "$directory/source-$field" "DBA 조회 결과 붙여넣기 입력 읽기"
            : > "$directory/input"
            complete=1; bytes=0
            while [[ "$line" != "." ]]; do
                bytes=$((bytes + ${#line} + 1))
                if (( bytes <= 8388608 )); then printf '%s\n' "$line" >> "$directory/input"; else complete=0; fi
                if ! ciip_read_input_line line; then : > "$directory/eof"; complete=0; break; fi
            done
            if (( ! complete )); then rm -f -- "$directory/input"; continue; fi
        fi
        if dbms_extract "$field" "$directory/input" > "$directory/payload"; then
            mv "$directory/payload" "$directory/$field"
        else
            printf '%s\n' '대상 또는 조회 결과가 일치하지 않아 해당 자료를 적용하지 않았습니다.' >&2 || :
        fi
        rm -f -- "$directory/input" "$directory/payload"
    done
}

dbms_capture() { dbms_record=("$@"); }

dbms_prepare_record() {
    if [[ "${dbms_record[3]}" == MANUAL ]]; then
        dbms_record[4]+=" 후속 인터뷰에서 대상 DB의 조회 결과와 기관 기록을 대조하세요."
    fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -f "${CIIP_COMMAND_LOG:-}" ]]; then
        if [[ "${dbms_record[6]}" == 대조* ]]; then
            dbms_record[5]+="${dbms_record[5]:+$'\n'}- 대조 상태: ${dbms_record[6]}"
        fi
        dbms_record[6]=""
    fi
    # 조회를 실행하지 않는 안내문은 미리보기와 저장본에 똑같이 표시한다.
    if declare -F tibero_reference_sql >/dev/null; then
        local tb_note
        if tb_note=$(tibero_reference_sql "$ITEM_ID" "${dbms_record[5]}") && [[ -n "$tb_note" ]]; then
            dbms_record[5]+=$'\n'"- 참고 조회(제출 자료와 별도): $tb_note"
        fi
    fi
}

dbms_run() (
    umask 077
    local -a dbms_record=()
    local scratch="" statement='' interrupted=0 before_summary="" before_evidence=""
    dbms_target
    dbms_check "$@"
    if ! is_runall_mode && [[ "${dbms_record[3]}" == MANUAL ]]; then
        dbms_ask_target "$ITEM_ID"
        scratch=$(mktemp -d) || return 1
        trap "$(printf 'rm -rf -- %q' "$scratch")" EXIT
        dbms_auto_catalog "$scratch" "$ITEM_ID"
        dbms_apply_input "$ITEM_ID" "$scratch"
        dbms_check "$@"
        if [[ "${dbms_record[3]}" == MANUAL ]]; then
            dbms_prepare_record
            before_summary="${dbms_record[4]}"
            before_evidence="${dbms_record[5]}"
            dbms_collect "$ITEM_ID" "$scratch"
            if [[ -s "$scratch/statement-$ITEM_ID" ]]; then ciip_load_statement statement < "$scratch/statement-$ITEM_ID" || return 1; fi
            if [[ -f "$scratch/interrupted-$ITEM_ID" ]]; then interrupted=1; fi
            dbms_apply_input "$ITEM_ID" "$scratch"
            dbms_check "$@"
        fi
    fi
    dbms_prepare_record
    # Only a named DB can share a history with an earlier inspection on this host.
    if [[ -z "$DBMS_TARGET" ]]; then previous_inspection() { return 0; }; fi
    if [[ -n "${CIIP_COMMAND_LOG:-}" && -f "${CIIP_COMMAND_LOG:-}" ]]; then
        dbms_finish_log
    fi
    if (( CIIP_INPUT_ENDED )); then
        CIIP_SKIP_PREVIEW=1
    elif [[ -n "$before_summary" && ! -f "$scratch/eof" &&
            ( "$before_summary" != "${dbms_record[4]}" || "$before_evidence" != "${dbms_record[5]}" ) ]]; then
        CIIP_SKIP_PREVIEW=0
    fi
    if declare -F tibero_report_notes >/dev/null && [[ "$ITEM_ID" != D-02 && "$ITEM_ID" != D-03 ]]; then
        local tb_extra=""
        if ciip_reference_begin; then
            tb_extra=$(tibero_report_notes "$ITEM_ID" "${dbms_record[5]}" 2>/dev/null) || tb_extra="- 참고 자료: 확인 불가"
            ciip_reference_end
        else
            tb_extra="- 참고 자료: 확인 불가 (임시 저장 실패)"
        fi
        if [[ -n "$tb_extra" ]]; then dbms_record[5]+=$'\n'"$tb_extra"; fi
    fi
    save_dual_result "${dbms_record[@]}" "$statement" "$interrupted"
    verify_result_saved "$ITEM_ID"
)

# 명령 기록에는 전체를 남기고 현황에서는 긴 목록만 줄인다.
dbms_note_lines() {
    local caption="$1" body="$2" entry shown n=0
    if [[ -z "$body" ]]; then printf -- '- 참고 %s: 없음\n' "$caption"; return; fi
    while IFS= read -r entry; do
        [[ "$entry" == *[![:space:]]* ]] || continue
        n=$((n + 1))
        if (( n <= 20 )); then
            ciip_display_name shown "$entry"
            printf -- '- 참고 %s: %s\n' "$caption" "$shown"
        fi
    done <<< "$body"
    if (( ! n )); then printf -- '- 참고 %s: 없음\n' "$caption"; fi
    if (( n > 20 )); then printf -- '- 참고 %s: 총 %d건 (앞 20건 표시, 나머지 생략)\n' "$caption" "$n"; fi
}

dbms_note_command() {
    local caption="$1" body
    shift
    if body=$(command_exec "$@" </dev/null 2>/dev/null); then
        dbms_note_lines "$caption" "$body"
    else
        printf -- '- 참고 %s: 확인 불가\n' "$caption"
    fi
}

dbms_note_usage() {
    local doc="$1"
    if [[ -n "$doc" && -f "$doc" && -r "$doc" ]]; then
        dbms_note_command '사용 구분 확인 계정' awk -F '\t' '
            {sub(/^\357\273\277/,""); sub(/\r$/,"")}
            NF==2 && $1!="" && $2 ~ /^(INDIVIDUAL|NON_INTERACTIVE)$/ {print $1 " / " $2}' "$doc"
    elif [[ -n "$doc" ]]; then
        printf '%s\n' '- 참고 사용 구분 확인 계정: 확인 불가'
    fi
}

dbms_note_host() {
    dbms_note_command '점검 호스트 운영체제' uname -a
    if [[ "${1:-}" == network ]]; then
        dbms_note_command '점검 시각' date '+%Y-%m-%d %H:%M:%S %Z'
        dbms_note_command '점검 호스트 인터페이스' ifconfig -a
    fi
}

dbms_note_audit_file() {
    local path="$1"
    if [[ -f "$path" && -r "$path" ]]; then
        dbms_note_config "$path" 'TIP 감사 설정' tip
    elif [[ ! -e "$path" && ! -L "$path" && -x "${path%/*}" ]]; then
        echo '- 참고 TIP 감사 설정: 파일 없음'
    else echo '- 참고 TIP 감사 설정: 확인 불가'; fi
}

# 서버 동일성이 확인되지 않은 경우에도 DB 서버의 계정이나 프로세스로 오해하지 않도록 점검 호스트를 명시한다.
dbms_note_os_accounts() {
    local dbfile
    for dbfile in /etc/passwd /etc/group; do
        if [[ -f "$dbfile" && -r "$dbfile" ]]; then
            dbms_note_command "점검 호스트 $dbfile" cat "$dbfile"
        else
            printf -- '- 참고 점검 호스트 %s: 확인 불가\n' "$dbfile"
        fi
    done
}

dbms_note_processes() {
    dbms_note_command "점검 호스트 $1 프로세스 (사용자 PID PPID 시작 시각 명령 인수)" bash -o pipefail -c '
        LC_ALL=C ps -e -o user= -o pid= -o ppid= -o stime= -o comm= -o args= | LC_ALL=C awk -v svc="$1" "$2"
    ' ciip "$1" '
        {
            name=$5; sub(/^.*\//,"",name)
            if (svc=="mysqld" && name !~ /^(mysqld|mysqld-debug|mysqld[.]bin|mariadbd)$/) next
            if (svc!="mysqld" && index(tolower($0),svc)==0 && !(svc=="ora" && name=="tnslsnr")) next
            if (name=="awk" || name=="ps" || name=="bash" || name=="sh") next
            print
        }'
}

# 점검기가 만든 CIIP_ 변수는 서버 값이 아니어서 뺀다.
dbms_note_environment() {
    dbms_note_command '점검 호스트 환경 변수' bash -o pipefail -c 'LC_ALL=C awk "$1" | LC_ALL=C sort' ciip '
        BEGIN {
            for (name in ENVIRON) {
                if (name ~ /^CIIP_/) continue
                value=ENVIRON[name]
                gsub(/[[:cntrl:]]/,"?",value)
                print name "=" value
            }
        }'
}

# 판정에 쓴 경로를 ls로 한 번 더 보여 준다. 인수: 현황 본문, 추가 경로...
dbms_note_paths() {
    local entry path pattern='^- [^/]*(/.*): [0-7]{3,4}( .*)?$'
    local -a paths=()
    while IFS= read -r entry; do
        [[ "$entry" != "- 상위"* && "$entry" =~ $pattern ]] || continue
        path="${BASH_REMATCH[1]}"
        if [[ -e "$path" ]]; then paths[${#paths[@]}]="$path"; fi
    done <<< "$1"
    shift
    for path in "$@"; do
        if [[ -e "$path" ]]; then paths[${#paths[@]}]="$path"; fi
    done
    if (( ${#paths[@]} )); then
        dbms_note_command '주요 파일 권한·소유자·크기·수정 시각' LC_ALL=C ls -ld "${paths[@]}"
    fi
}

dbms_note_metadata() {
    local file="$1" title="$2"
    if [[ -e "$file" || -L "$file" ]]; then
        dbms_note_command "$title" LC_ALL=C ls -ald "$file"
    elif [[ -x "${file%/*}" ]]; then printf -- '- 참고 %s: 파일 없음\n' "$title"
    else printf -- '- 참고 %s: 확인 불가\n' "$title"; fi
}

# 원본 ls -la는 그대로 보존한다. 현황에는 점 항목과 블록 합계를 빼고
# 파일명·링크 대상의 줄바꿈을 이스케이프한 목록에서 앞 20개와 건수를 얻는다.
dbms_note_directory() {
    local title="$1" path="$2" listing row n=0
    if [[ ! -d "$path" || ! -r "$path" || ! -x "$path" ]] ||
       ! command_exec LC_ALL=C ls -la "$path" >/dev/null 2>&1 ||
       ! listing=$(command_exec LC_ALL=C bash -o pipefail -c '
            ls -lAb "$1" | awk "$2"
        ' ciip "$path" 'NR==1 && /^total[[:space:]]/ {next}
            {if (++n<=20) print} END {print n+0}' 2>/dev/null); then
        printf -- '- 참고 %s: 확인 불가\n' "$title"
        return 0
    fi
    n=${listing##*$'\n'}
    if [[ "$n" == 0 ]]; then printf -- '- 참고 %s: 없음\n' "$title"; return 0; fi
    while IFS= read -r row; do
        printf -- '- 참고 %s: %s\n' "$title" "$row"
    done <<< "${listing%$'\n'*}"
    if (( n > 20 )); then printf -- '- 참고 %s: 총 %d건 (앞 20건 표시, 나머지 생략)\n' "$title" "$n"; fi
}

# awk 및 명령 치환 전에 NUL의 위치를 보존한다. 파일의 실제 행 번호는 바뀌지 않는다.
dbms_note_config() {
    local file="$1" title="$2" style="$3" body
    if [[ -f "$file" && -r "$file" ]]; then
        # Only the audit lines are listed for this file, so keep the whole file in the raw output.
        [[ "$style" != tip ]] || command_exec cat -- "$file" >/dev/null 2>&1 || :
        if body=$(command_exec LC_ALL=C bash -o pipefail -c '
            {
                while IFS= read -r -d "" part; do printf "%s%s" "$part" "\x00"; done
                printf "%s" "$part"
            } < "$1" | awk -v style="$2" "$3"
        ' ciip "$file" "$style" '
            style=="mysql" && /^#/ {next}
            style=="tip" {
                if (toupper($0) ~ /^[ \t]*[A-Z_0-9]*AUDIT[A-Z_0-9]*[ \t]*=/) print
                next
            }
            {print NR ": " $0}' 2>/dev/null); then
            dbms_note_lines "$title" "$body"
            if [[ "$style" == listener ]]; then oracle_listener_keys "$body"; fi
        else
            printf -- '- 참고 %s: 확인 불가\n' "$title"
        fi
    elif [[ ! -e "$file" && ! -L "$file" && -x "${file%/*}" ]]; then printf -- '- 참고 %s: 파일 없음\n' "$title"
    else printf -- '- 참고 %s: 확인 불가\n' "$title"; fi
}
