#!/bin/bash
# 점검 결과의 JSON·텍스트 출력과 전수 실행 집계

# Solaris 기본 도구는 설치 상태에 따라 다르다. PATH는 바꾸지 않고
# 이 Bash에서 세 명령만 검증한 실행 파일에 연결한다.
if [[ "${OSTYPE:-}" == solaris* || "${OSTYPE:-}" == sunos* ]]; then
    ciip_solaris_tool() {
        local name="$1" path output required
        local -a choices
        choices=("$(type -P "$name" || :)" "/usr/xpg4/bin/$name")
        case "$name" in
            awk) required='-F -v -f, 함수와 문자열 처리'
                 choices+=("$(type -P nawk || :)" /usr/bin/nawk) ;;
            grep) required='-E -i -q -F -x -c' ;;
            sed) required='-n, 기본 정규식 캡처와 역참조' ;;
        esac
        for path in "${choices[@]}"; do
            [[ -f "$path" && -x "$path" ]] || continue
            [[ "$path" == /* ]] || path="$PWD/$path"
            case "$name" in
                awk)
                    output=$(LC_ALL=C "$path" -F: -v key=ok '
                        function norm(s) { sub(/^ +/, "", s); gsub(/!/, "", s); return tolower(s) }
                        norm($2) == key && match($1, /^[[:alpha:]]+$/) { print toupper(key) }
                    ' <<< 'a: OK!!' 2>/dev/null) && [[ "$output" == OK ]] &&
                        LC_ALL=C "$path" -v key=ok -f /dev/null </dev/null >/dev/null 2>&1 || continue ;;
                grep)
                    output=$(LC_ALL=C "$path" -Eiq '^(ok|yes)$' <<< 'OK' 2>/dev/null) && [[ -z "$output" ]] &&
                        output=$(LC_ALL=C "$path" -qxF -- 'a.b' <<< 'a.b' 2>/dev/null) && [[ -z "$output" ]] &&
                        output=$(LC_ALL=C "$path" -c '^ok$' <<< $'no\nok' 2>/dev/null) &&
                        [[ "$output" == 1 ]] || continue ;;
                sed)
                    output=$(LC_ALL=C "$path" -n 's/^[[:space:]]*"\([^"]*\)"$/\1/p' <<< $'skip\n "ok"' 2>/dev/null) &&
                        [[ "$output" == ok ]] || continue ;;
            esac
            hash -p "$path" "$name" && return 0
        done
        printf '[ERROR] Solaris %s 선택 실패. 필요한 기능(%s)을 지원하는 실행 파일을 확인하세요.\n' "$name" "$required" >&2
        return 1
    }
    ciip_solaris_tool awk && ciip_solaris_tool grep && ciip_solaris_tool sed || exit 1
fi

# 설정 파일에 다른 인코딩(EUC-KR 등)의 주석이 있으면 UTF-8 로캘의 GNU 도구는 그 글자를
# ".*"에 맞추지 않거나 파일을 이진 자료로 본다. 세 명령은 언제나 바이트 단위로 읽는다.
awk() ( export LC_ALL=C; exec awk "$@" )
sed() ( export LC_ALL=C; exec sed "$@" )
grep() ( export LC_ALL=C; exec grep "$@" )

if ! declare -F ciip_tmp_init >/dev/null; then
    unset CIIP_TMP_RUN CIIP_TMP_OWNER
    CIIP_SKIP_PREVIEW=0
fi
ciip_owner_mode() {
    [[ -d "$1" && ! -L "$1" && -O "$1" ]] &&
        [[ "$(LC_ALL=C command -p ls -ld "$1" 2>/dev/null)" == drwx------* ]]
}

# Bash 3.2 leaves the shell under "set -e" when "command" fails, even before
# "||" or in a condition. A subshell keeps that failure an ordinary status.
ciip_system() ( command -p "$@" )

ciip_private_dir() {
    [[ -d "$1" && ! -L "$1" && -w "$1" && -x "$1" ]] || return 1
    (( CIIP_TMP_FIXED_MODE )) || ciip_owner_mode "$1"
}

ciip_tmp_prepare_root() {
    local root="$CIIP_TMP_ROOT" probe="$CIIP_TMP_ROOT/probe.$$.$RANDOM$RANDOM"
    [[ -d "$root" && ! -L "$root" && -w "$root" && -x "$root" ]] || return 1
    ciip_owner_mode "$root" && return 0
    if [[ -O "$root" ]]; then
        ciip_system chmod 700 "$root" 2>/dev/null || :
        ciip_owner_mode "$root" && return 0
    fi
    # Check a directory we just created. A foreign or permissive existing
    # directory alone is never evidence of fixed mount permissions.
    (umask 077; command -p mkdir "$probe") 2>/dev/null || return 1
    ciip_system chmod 700 "$probe" 2>/dev/null || :
    if ! ciip_owner_mode "$probe" && [[ -d "$probe" && ! -L "$probe" &&
          ( -O "$root" || ! -O "$probe" ) ]]; then
        CIIP_TMP_FIXED_MODE=1
    fi
    ciip_system rmdir "$probe" 2>/dev/null || return 1
    (( CIIP_TMP_FIXED_MODE )) || return 1
    printf '%s\n' '파일 시스템에서 소유자 전용 권한을 적용할 수 없습니다. 임시 파일은 보고서와 같은 수준으로 보호됩니다.' >&2
}

ciip_tmp_cleanup() {
    [[ "${CIIP_TMP_OWNER:-}" == "$$:$BASH_SUBSHELL" ]] || return 0
    if [[ -n "${CIIP_TMP_RUN:-}" && "$CIIP_TMP_RUN" == "$CIIP_TMP_ROOT"/run.* &&
          ! -L "$CIIP_TMP_ROOT" && ! -L "${CIIP_TMP_ROOT%/*}" ]]; then
        ciip_system rm -rf -- "$CIIP_TMP_RUN" || :
        CIIP_TMP_RUN=""
        ciip_system rmdir "$CIIP_TMP_ROOT" 2>/dev/null || :
        if (( CIIP_TMP_NEW_RESULTS )); then ciip_system rmdir "${CIIP_TMP_ROOT%/*}" 2>/dev/null || :; fi
    fi
}

ciip_tmp_init() {
    local base="${SCRIPT_DIR:-$PWD}" parent part rest candidate attempt
    [[ "$base" == /* ]] || base="$PWD/$base"
    CIIP_TMP_ROOT="${base%/}/results/tmp"
    CIIP_TMP_RUN=""
    CIIP_TMP_OWNER="$$:$BASH_SUBSHELL"
    CIIP_TMP_FAILED=1
    CIIP_TMP_NEW_RESULTS=0
    CIIP_TMP_FIXED_MODE=0
    export TMPDIR=/dev/null
    # Another script that ends in the same folder may remove the empty results
    # folder between these steps, so each attempt starts from it again.
    for attempt in 1 2 3 4 5 6 7 8; do
        [[ ! -L "$base/results" ]] || return 1
        if [[ ! -d "$base/results" ]] && (umask 077; command -p mkdir "$base/results") 2>/dev/null; then
            CIIP_TMP_NEW_RESULTS=1
        fi
        [[ ! -L "$base/results" && -d "$base/results" && -w "$base/results" && -x "$base/results" ]] || continue
        CIIP_TMP_ROOT="${base%/}/results/tmp"
        if [[ -d "$CIIP_TMP_ROOT" && ! -L "$CIIP_TMP_ROOT" && ! -O "$CIIP_TMP_ROOT" &&
              "${CIIP_COMMAND_PARENT:-}" != "$CIIP_TMP_ROOT"/run.* ]]; then
            CIIP_TMP_ROOT="$CIIP_TMP_ROOT-$EUID"
        fi
        (umask 077; command -p mkdir "$CIIP_TMP_ROOT") 2>/dev/null || :
        ciip_tmp_prepare_root || continue
        parent="$CIIP_TMP_ROOT"
        # Validate every component, including intermediate batch directories.
        if [[ "${CIIP_COMMAND_PARENT:-}" == "$parent"/run.* ]]; then
            rest="${CIIP_COMMAND_PARENT#"$parent"/}/"
            while [[ -n "$rest" ]]; do
                part="${rest%%/*}"; rest="${rest#*/}"
                if [[ ! "$part" =~ ^(run|item)\.[0-9]+\.[0-9]+$ ]] || ! ciip_private_dir "$parent/$part"; then
                    parent="$CIIP_TMP_ROOT"
                    break
                fi
                parent="$parent/$part"
            done
        fi
        candidate="$parent/run.$$.$RANDOM$RANDOM"
        if (umask 077; command -p mkdir "$candidate") 2>/dev/null && ciip_private_dir "$candidate"; then
            CIIP_TMP_RUN=$candidate
            export TMPDIR="$candidate" CIIP_COMMAND_PARENT="$candidate"
            CIIP_TMP_FAILED=0
            return 0
        fi
    done
    return 1
}

if [[ -z "${CIIP_TMP_RUN:-}" || "${CIIP_TMP_OWNER:-}" != "$$:$BASH_SUBSHELL" ]]; then
    ciip_tmp_init || printf '%s\n' '임시 저장 폴더를 준비할 수 없습니다. results 폴더 권한을 확인하세요.' >&2
    trap 'ciip_tmp_cleanup' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
fi

source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/evidence.sh" || return 1

LAST_SAVED_ITEM_ID=""
LAST_SAVED_VERDICT=""
RESULT_DIR_BASE="results"
DATE_SUFFIX=$(date +%Y%m%d)
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

get_hostname() {
    # 방법 1: hostname 명령 (대부분의 시스템)
    if command -v hostname >/dev/null 2>&1; then
        hostname 2>/dev/null && return 0
    fi

    # 방법 2: HOSTNAME 환경변수 (Docker 컨테이너 등)
    if [ -n "${HOSTNAME:-}" ]; then
        echo "$HOSTNAME"
        return 0
    fi

    # 방법 3: /etc/hostname 파일 (Linux)
    if [ -f /etc/hostname ]; then
        cat /etc/hostname 2>/dev/null | tr -d '\n' && return 0
    fi

    # 방법 4: uname -n (POSIX 표준)
    if command -v uname >/dev/null 2>&1; then
        uname -n 2>/dev/null && return 0
    fi

    # 모든 방법 실패 시
    echo "unknown"
    return 1
}

check_disk_space() {
    local required_mb=100
    local listing available_mb
    if ! listing=$(LC_ALL=C df -Pk "${SCRIPT_DIR:-.}" 2>/dev/null) ||
       ! available_mb=$(printf '%s\n' "$listing" | LC_ALL=C awk '
           END {
               if (NR < 2 || $4 !~ /^[0-9]+$/) exit 1
               printf "%.0f", int($4 / 1024)
           }
       '); then
        echo "디스크 가용 공간을 확인할 수 없어 점검을 계속합니다." >&2
        return 0
    fi

    if [ "$available_mb" -lt "$required_mb" ]; then
        echo "❌ 치명적 오류: 디스크 공간 부족" >&2
        echo "필요: ${required_mb}MB, 가용: ${available_mb}MB" >&2
        exit 1
    fi

    echo "디스크 공간 확인: ${available_mb}MB 가용" >&2
}

result_timestamp() {
    local timestamp
    if timestamp="$(date -Iseconds 2>/dev/null)" && [[ -n "$timestamp" ]]; then
        printf '%s\n' "$timestamp"
    else
        LC_ALL=C date -u '+%Y-%m-%dT%H:%M:%SZ'
    fi
}

is_runall_mode() {
    [ "${UNIX_RUNALL_MODE:-0}" = "1" ] || \
    [ "${WS_RUNALL_MODE:-0}" = "1" ] || \
    [ "${PC_RUNALL_MODE:-0}" = "1" ] || \
    [ "${DBMS_RUNALL_MODE:-0}" = "1" ]
}

# 현황에서 이름 하나를 한 줄로 표시한다. 원래 역슬래시와 제어 문자 표기를 구별한다.
# ciip_display_name 변수명 "$name" (반복문 안에서도 별도 프로세스를 만들지 않는다.)
ciip_display_name() {
    local LC_ALL=C _cdn_value="$2" _cdn_char _cdn_hex
    _cdn_value=${_cdn_value//\\/\\\\}
    _cdn_value=${_cdn_value//$'\n'/\\n}
    _cdn_value=${_cdn_value//$'\r'/\\r}
    _cdn_value=${_cdn_value//$'\t'/\\t}
    while [[ "$_cdn_value" == *[[:cntrl:]]* ]]; do
        _cdn_char=${_cdn_value#*"${_cdn_value%%[[:cntrl:]]*}"}
        _cdn_char=${_cdn_char:0:1}
        printf -v _cdn_hex '\\x%02X' "'$_cdn_char"
        _cdn_value=${_cdn_value//"$_cdn_char"/$_cdn_hex}
    done
    _cdn_value=${_cdn_value//$'\302\205'/\\u0085}
    _cdn_value=${_cdn_value//$'\342\200\250'/\\u2028}
    _cdn_value=${_cdn_value//$'\342\200\251'/\\u2029}
    printf -v "$1" '%s' "$_cdn_value"
}

# Report text goes through pipes. A here-document or here-string needs a temporary file,
# and on a full disk Bash would only warn and hand over empty text.
escape_json_string() {
    printf '%s\n' "$1" | LC_ALL=C awk '
        BEGIN {
            for (code = 1; code < 32; code++) {
                escapes[sprintf("%c", code)] = sprintf("\\u%04x", code)
            }
            escapes["\t"] = "\\t"
            escapes["\r"] = "\\r"
            escapes["\\"] = "\\\\"
            escapes["\""] = "\\\""
            for (code = 128; code < 256; code++) byte[sprintf("%c", code)] = code
        }
        # Work in the C locale so even a malformed sequence can be read byte by byte.
        function width(s, pos,    a,b,c,d) {
            a = byte[substr(s,pos,1)]
            b = byte[substr(s,pos+1,1)]
            if (a < 194 || a > 244 || b < 128 || b > 191) return 0
            if (a < 224) return 2
            c = byte[substr(s,pos+2,1)]
            if (c < 128 || c > 191 || (a == 224 && b < 160) || (a == 237 && b >= 160)) return 0
            if (a < 240) return 3
            d = byte[substr(s,pos+3,1)]
            if (d < 128 || d > 191 || (a == 240 && b < 144) || (a == 244 && b >= 144)) return 0
            return 4
        }
        function literal(s,    n,parts,j,res) {
            n = split(s,parts,/\\/)
            res = parts[1]
            for (j = 2; j <= n; j++) res = res "\\\\" parts[j]
            return res
        }
        function printable(s,    pos,ch,size,result,start) {
            start = 1
            for (pos = 1; pos <= length(s); pos += size) {
                ch = substr(s,pos,1)
                if (ch !~ /[\200-\377]/) {
                    size = 1
                } else if (!(size = width(s,pos))) {
                    size = 1
                    result = result literal(substr(s,start,pos-start)) sprintf("\\x%02X", byte[ch])
                    start = pos + 1
                }
            }
            if (start == 1) return s
            return "(바이트 이스케이프) " result literal(substr(s,start))
        }
        {
            if (NR > 1) printf "%s", "\\n"
            if ($0 ~ /[\200-\377]/) $0 = printable($0)
            for (i = 1; i <= length($0); i++) {
                char = substr($0, i, 1)
                printf "%s", (char in escapes ? escapes[char] : char)
            }
        }
    '
}

# Each report gets a random suffix even when several checks finish in the same second.
new_inspection_id() {
    local token
    token=$(LC_ALL=C od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]')
    [[ "$token" =~ ^[0-9a-f]{32}$ ]] || return 1
    printf '%s_%s' "$TIMESTAMP" "$token"
}

# Read the pretty-printed local report format. Skip incomplete files and unrelated items.
previous_inspection() {
    local hostname="$1" item="$2" root="$3" path
    local -a files=()
    for path in "$root"/*/"${hostname}_${item}_result_"*.json \
                "$root"/*/"${hostname}_"*_all_results_*.json; do
        [[ -f "$path" && ! -L "$path" ]] && files+=("$path")
    done
    # Older vendor web runners kept named item records in the platform-wide directory.
    if [[ -n "${CIIP_REPORT_INSTANCE:-}" && "$root" == */results/instances/"$CIIP_REPORT_INSTANCE" ]]; then
        for path in "${root%/instances/*}"/*/"${hostname}_WS_"*_all_results_*.json; do
            [[ -f "$path" && ! -L "$path" ]] && files+=("$path")
        done
    fi
    (( ${#files[@]} )) || return 0
    CIIP_HISTORY_HOST="$hostname" CIIP_HISTORY_ITEM="$item" CIIP_HISTORY_INSTANCE="${CIIP_REPORT_INSTANCE:-}" LC_ALL=C awk '
        BEGIN {
            target = ENVIRON["CIIP_HISTORY_HOST"]
            control = ENVIRON["CIIP_HISTORY_ITEM"]
            instance = ENVIRON["CIIP_HISTORY_INSTANCE"]
        }
        function field(line) {
            sub(/^ *"[^"]+": "/, "", line)
            sub(/",?$/, "", line)
            return line
        }
        function choose() {
            if (name != control || host != target || reported_instance != instance) return
            if (!id) id = "legacy-" stem "-" control
            if (seq > file_seq || (seq == file_seq && id > file_id)) {
                file_seq = seq; file_id = id
            }
        }
        function finish() {
            if ((!legacy && last != "}") || (legacy && last !~ /^"execution_errors":\[.*\]\}$/) || !file_id) return
            if (file_seq > best_seq || (file_seq == best_seq && stamp > best_stamp) ||
                (file_seq == best_seq && stamp == best_stamp && file_id > best_id)) {
                best_seq = file_seq; best_id = file_id; best_stamp = stamp
            }
        }
        FNR == 1 {
            if (NR > 1) finish()
            stem = FILENAME; sub(/^.*\//, "", stem); sub(/\.json$/, "", stem)
            stamp = stem; sub(/^.*_(result|all_results)_/, "", stamp)
            file_seq = -1; file_id = ""; last = ""; batch = 0; legacy = 0
            vendor_archive = (instance != "" && $0 ~ /^\{"category":"WS","platform":"(JEUS|WebtoB)",/)
        }
        vendor_archive && /^"timestamp":".*","hostname":".*","items":\[$/ { legacy = 1; batch = 1 }
        /^\}$/ && legacy { choose() }
        /^  "items": \[$/ { batch = 1 }
        /^\{$|^    \{$/ { id = ""; host = ""; name = ""; reported_instance = ""; seq = 0 }
        /^  "item_id": "|^      "item_id": "/ { name = field($0) }
        /^  "instance": "|^      "instance": "/ { reported_instance = field($0) }
        /^  "hostname": "|^      "hostname": "/ { host = field($0) }
        /^  "inspection_id": "|^      "inspection_id": "/ { id = field($0) }
        /^  "inspection_sequence": |^      "inspection_sequence": / {
            value = $0; sub(/^.*: /, "", value); seq = value + 0
        }
        /^\}$/ && !batch { choose() }
        /^    \},?$/ && batch { choose() }
        NF { last = $0 }
        END { finish(); if (best_id) printf "%d\t%s\n", best_seq, best_id }
    ' "${files[@]}"
}

generate_json_content() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"
    local final_result="$4"
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    local inspection_id="${inspection_id:-}" inspection_sequence="${inspection_sequence:-1}" previous_json="${previous_json:-null}"
    if [[ -z "$inspection_id" ]]; then
        inspection_id=$(new_inspection_id) || return 1
    fi
    local field escaped
    for field in item_id item_name status final_result inspection_summary command_result \
        command_executed guideline_purpose guideline_threat guideline_criteria_good \
        guideline_criteria_bad guideline_remediation; do
        escaped=$(escape_json_string "${!field}") || return 1
        printf -v "$field" '%s' "$escaped"
    done

    local hostname instance_json=""
    if [[ -n "${CIIP_REPORT_INSTANCE:-}" ]]; then
        printf -v instance_json '\n  "instance": "%s",' "$(escape_json_string "$CIIP_REPORT_INSTANCE")"
    fi
    hostname=$(escape_json_string "$(get_hostname)")

    printf '%s\n' \
        '{' \
        "  \"item_id\": \"${item_id}\"," \
        "  \"item_name\": \"${item_name}\",${instance_json}" \
        "  \"inspection_id\": \"${inspection_id}\"," \
        "  \"inspection_sequence\": ${inspection_sequence}," \
        "  \"previous_inspection_id\": ${previous_json}," \
        '  "inspection": {' \
        "    \"summary\": \"${inspection_summary}\"," \
        "    \"status\": \"${status}\"" \
        '  },' \
        "  \"final_result\": \"${final_result}\"," \
        "  \"command\": \"${command_executed}\"," \
        "  \"command_result\": \"${command_result}\"," \
        "  \"operator_statement\": \"$(escape_json_string "${CIIP_STATEMENT:-}")\",${statement_status_json:-}${service_state_json:-}" \
        '  "guideline": {' \
        "    \"purpose\": \"${guideline_purpose}\"," \
        "    \"security_threat\": \"${guideline_threat}\"," \
        "    \"judgment_criteria_good\": \"${guideline_criteria_good}\"," \
        "    \"judgment_criteria_bad\": \"${guideline_criteria_bad}\"," \
        "    \"remediation\": \"${guideline_remediation}\"" \
        '  },' \
        "  \"timestamp\": \"$(result_timestamp)\"," \
        "  \"hostname\": \"${hostname}\"" \
        '}'
}

# 새 보고서와 디렉터리만 소유자 전용으로 만들고 호출자의 umask는 유지한다.
make_report_directory() (
    umask go-rwx
    mkdir -p "$1"
)

create_result_file_path() {
    local item_id="$1"
    local script_dir="${2:-${SCRIPT_DIR}}"
    local platform_dir="${script_dir}/${RESULT_DIR_BASE}/${DATE_SUFFIX}"
    local hostname=$(get_hostname)

    # 날짜별 폴더 생성 (FR-003: results/YYYYMMDD/ 구조)
    make_report_directory "${platform_dir}" || return 1

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    echo "${platform_dir}/${hostname}_${item_id}_result_${LAST_INSPECTION_ID:-$TIMESTAMP}"
}

# Only clean up a file after this process has opened it without overwriting a prior report.
ciip_write_new_report() (
    umask go-rwx
    set -C
    exec > "$1" || exit 1
    if ! cat; then
        rm -- "$1"
        exit 1
    fi
)

save_json_result() {
    local item_id="$1"
    local item_name="$2"
    local status="$3"           # 양호, 취약, 수동진단, N/A
    local final_result="$4"      # GOOD, VULNERABLE, MANUAL, N/A
    local inspection_summary="$5"
    local command_result="$6"
    local command_executed="$7"
    local guideline_purpose="$8"
    local guideline_threat="$9"
    local guideline_criteria_good="${10}"
    local guideline_criteria_bad="${11}"
    local guideline_remediation="${12}"

    # JSON 결과 생성 (generate_json_content 함수 호출 - escaping 포함)
    local json_content
    json_content=$(generate_json_content \
        "${item_id}" \
        "${item_name}" \
        "${status}" \
        "${final_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${guideline_purpose}" \
        "${guideline_threat}" \
        "${guideline_criteria_good}" \
        "${guideline_criteria_bad}" \
        "${guideline_remediation}") || return 1

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if is_runall_mode; then
        printf '%s\n' "$json_content" || return 1
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path
    result_path=$(create_result_file_path "${item_id}") || return 1
    printf '%s\n' "$json_content" | ciip_write_new_report "${result_path}.json" || return 1

    echo "${result_path}.json"
}

# 개별·일괄 보고서의 공통 머리말. 형식은 docs/report-format.md를 따른다.
ciip_report_header() {
    local title="$1" category="$2" platform="$3"
    printf '%s\n' \
        '==============================================================================' \
        'KISA-CIIP-2026 Vulnerability Assessment Scripts' \
        'Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.' \
        '==============================================================================' \
        '' \
        '=================================================================' \
        "KISA 취약점 진단 시스템 - ${title}" \
        '=================================================================' \
        '' \
        "카테고리: ${category}" \
        "플랫폼: ${platform}${CIIP_REPORT_INSTANCE:+ (인스턴스 ${CIIP_REPORT_INSTANCE})}" \
        "진단 시간: $(date '+%Y-%m-%d %H:%M:%S')" \
        "호스트네임: $(get_hostname)" \
        ''
}

# 개별 점검의 카테고리와 플랫폼은 같은 폴더의 일괄 실행기와 같은 값을 쓴다.
ciip_report_scope() {
    local runner name
    CIIP_REPORT_CATEGORY="미지정" CIIP_REPORT_PLATFORM="미지정"
    for runner in "${SCRIPT_DIR:-.}"/*_run_all.sh; do
        [[ -f "$runner" ]] || return 0
        name="${runner##*/}"; name="${name%_run_all.sh}"; name="${name#*.}"
        CIIP_REPORT_CATEGORY="${name%%_*}" CIIP_REPORT_PLATFORM="${name#*_}"
        name=$(sed -n 's/^\(readonly \)*CATEGORY="\([^"]*\)".*/\2/p' "$runner" | head -1) || name=""
        [[ -z "$name" ]] || CIIP_REPORT_CATEGORY="$name"
        return 0
    done
}

# JSON 레코드 하나를 항목 블록으로 출력한다. 개별·일괄이 같은 함수를 쓴다.
# 값은 줄 단위로 흘려보내 큰 원본 출력도 한 문자열로 이어 붙이지 않는다.
ciip_render_item() {
    CIIP_RENDER_VIEW="${1:-report}" LC_ALL=C awk '
        BEGIN { view = ENVIRON["CIIP_RENDER_VIEW"] }
        function odd_backslash(text) {
            return match(text, /\\+$/) && RLENGTH % 2
        }
        function out(line) {
            if (line == "") { blanks++; return }
            if (printed) while (blanks > 0) { print ""; blanks-- }
            blanks = 0; printed = 1
            print line
        }
        function section(title) { print "\n" title; printed = 0; blanks = 0 }
        function commands() {
            blanks = 0
            if (has("report_target")) out("- 점검 대상: " value("report_target"))
            if (has("service_state")) out("- 서비스 상태: " value("service_state"))
            if (!printed) out("- 확인한 내용 없음")
            section("[실행 명령 및 결과]")
            raw = 1
        }
        function flush(    line) {
            line = buffer; buffer = ""
            if (collecting) { collected = collected (collected == "" ? "" : "\n") line; return }
            if (evidence && !raw && line == "[원본 출력]") { commands(); return }
            out(line)
        }
        function has(key) { return (key in from) && (to[key] > from[key] || q[from[key]] != "") }
        # Decode each JSON escape once so literal Windows paths and quoted text survive.
        function emit(key,    j, m, x, parts, piece, c) {
            if (!(key in from)) { flush(); return }
            for (j = from[key]; j <= to[key]; j++) {
                piece = q[j]
                if (j < to[key]) piece = substr(piece, 1, length(piece) - 1)
                m = split(piece, parts, /\\/)
                if (m) buffer = buffer parts[1]
                for (x = 2; x <= m; x++) {
                    if (parts[x] == "") {
                        buffer = buffer "\\"; x++
                        if (x <= m) buffer = buffer parts[x]
                        continue
                    }
                    c = substr(parts[x], 1, 1)
                    if (c == "n") flush()
                    else if (c == "t") buffer = buffer "\t"
                    else if (c == "r") buffer = buffer "\r"
                    else if (c == "/") buffer = buffer "/"
                    else buffer = buffer "\\" c
                    buffer = buffer substr(parts[x], 2)
                }
                if (j < to[key]) buffer = buffer "\""
            }
            flush()
        }
        function value(key) {
            collecting = 1; collected = ""; emit(key); collecting = 0
            return collected
        }
        { record = record $0 "\n" }
        END {
            # A regex, because older awk also splits at newlines for a one-character string.
            n = split(record, q, /"/)
            for (i = 2; i <= n; i = last + 2) {
                last = i
                while (last < n && odd_backslash(q[last])) last++
                if (pending != "") {
                    if (!(pending in from)) { from[pending] = i; to[pending] = last }
                    pending = ""
                } else if (q[last + 1] ~ /^[ \t\r\n]*:[ \t\r\n]*$/) pending = q[i]
            }
            if (view == "summary") { emit("summary"); exit }
            separator = "============================================================"
            id = value("item_id")
            print separator
            print "[" id "]" value("item_name")
            print separator
            print "[" id "-START]\n"
            emit("summary")
            section("[현황]")
            evidence = 1; emit("command_result"); evidence = 0
            if (!raw) {
                commands()
                command = value("command")
                if (index(command, "실행 없음: ") == 1)
                    out("(실행한 명령 없음: " substr(command, length("실행 없음: ") + 1) ")")
                else if (command == "") out("(실행한 명령 없음: 사유 기록 없음)")
                else { emit("command"); out("(원본 출력 기록 없음)") }
            }
            state = value("operator_statement_status")
            if (view != "preview" && ((state != "" && state != "미질문") || has("operator_statement"))) {
                section("응답 상태: " (state == "" ? "답변" : state))
                buffer = "담당자 진술: "; emit("operator_statement")
            }
            print "\n[" id "-END]"
            print "\n[" id "]Result : " value("final_result")
            section("[참고]")
            buffer = "진단 목적: "; emit("purpose")
            buffer = "보안 위협: "; emit("security_threat")
            buffer = "양호 기준: "; emit("judgment_criteria_good")
            buffer = "취약 기준: "; emit("judgment_criteria_bad")
            buffer = "조치 방법: "; emit("remediation")
            print "\n" separator
        }
    '
}

# 질문과 같은 출력에 응답 전 블록을 표시한다. 화면 오류는 보고서 저장에 영향을 주지 않는다.
ciip_show_item() {
    ciip_render_item preview >&2 || :
}

ciip_show_batch_item() {
    if [[ -n "${2:-}" ]]; then
        printf '%s\n' "$2" | ciip_show_item || :
    else
        ciip_render_failed_item "$1" "진단 스크립트가 올바른 결과를 반환하지 않음" >&2 || :
    fi
}

# Do not mistake a missing report tool for an invalid item record.
ciip_require_batch_tools() {
    local tool
    for tool in awk iconv wc date mktemp "$@"; do
        if ! type -P "$tool" >/dev/null 2>&1; then
            printf '[ERROR] 일괄 보고서 작성 불가 (%s 명령 없음)\n' "$tool" >&2
            return 1
        fi
    done
}

# DBMS와 상용 웹은 수집 화면과 최종 보고서에서 같은 실패 사유를 쓴다.
ciip_batch_error_reason() {
    if [[ ! -f "$SCRIPT_DIR/${1//-/}_check.sh" ]]; then
        printf 'missing script'
    elif (( $2 != 0 )); then
        printf 'exit status %s' "$2"
    else
        case "$3" in
            2) printf 'wrong or missing item_id' ;;
            3) printf 'invalid final_result' ;;
            4) printf 'inspection.status does not match final_result' ;;
            *) printf 'unable to read a JSON result' ;;
        esac
    fi
}

# 결과를 받지 못한 항목도 블록을 남긴다.
ciip_render_failed_item() {
    local id="$1" reason="$2" name separator="============================================================"
    name=$(sed -n 's/^ITEM_NAME="\(.*\)"[[:space:]]*$/\1/p' "${SCRIPT_DIR:-.}/${id//-/}_check.sh" 2>/dev/null | head -1) || name=""
    printf '%s\n[%s]%s\n%s\n[%s-START]\n\n점검 결과를 받지 못했습니다: %s\n\n[%s-END]\n\n[%s]Result : ERROR\n\n%s\n' \
        "$separator" "$id" "$name" "$separator" "$id" "$reason" "$id" "$id" "$separator"
}

# 요약 파일 없이 한 번에 쓰는 일괄 실행기용. 블록 파일과 판정 파일을 받는다.
ciip_report_batch_text() {
    local category="$1" platform="$2" total="$3" blocks="$4" verdicts="$5" rule
    rule='-----------------------------------------------------------------'
    ciip_report_header "전체 항목 진단 결과" "$category" "$platform" || return 1
    printf '%s\n상세 진단 결과\n%s\n' "$rule" "$rule"
    cat -- "$blocks" || return 1
    ciip_report_statistics "$total" < "$verdicts"
}

# 표준 입력의 "항목ID 판정" 줄로 통계와 꼬리말을 만든다.
ciip_report_statistics() {
    CIIP_STATS_TOTAL="$1" CIIP_STATS_FINISHED="$(date '+%Y-%m-%d %H:%M:%S')" LC_ALL=C awk '
        BEGIN { total = ENVIRON["CIIP_STATS_TOTAL"]; finished = ENVIRON["CIIP_STATS_FINISHED"] }
        function list(title, key) {
            print rule; printf "%s (%d개)\n", title, count[key]; print rule
            print ids[key]
            if (count[key]) print ""
        }
        NF >= 2 {
            key = $2
            if (key != "GOOD" && key != "VULNERABLE" && key != "MANUAL" && key != "N/A") key = "ERROR"
            ids[key] = ids[key] (count[key]++ ? "\n" : "") $1
        }
        END {
            rule = "-----------------------------------------------------------------"
            footer = "================================================================="
            known = count["GOOD"] + count["VULNERABLE"] + count["MANUAL"] + count["N/A"]
            if (known + count["ERROR"] < total) count["ERROR"] = total - known
            print "\n" rule "\n진단 통계\n" rule
            printf "총 항목: %d\n양호: %d\n취약: %d\nN/A: %d\n진단 실패: %d\n수동: %d\n", \
                total, count["GOOD"], count["VULNERABLE"], count["N/A"], count["ERROR"], count["MANUAL"]
            printf "양호율: %.1f%%\n\n", total ? count["GOOD"] * 100 / total : 0
            list("양호 항목", "GOOD"); list("취약 항목", "VULNERABLE"); list("수동 진단 항목", "MANUAL")
            list("해당 없음 항목", "N/A"); list("진단 실패 항목", "ERROR")
            print footer "\n진단 시간: " finished "\n" footer
        }
    '
}

save_text_result() {
    # Run-all 모드: 파일 생성 안함
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일로 저장
    local result_path record CIIP_REPORT_CATEGORY CIIP_REPORT_PLATFORM
    result_path=$(create_result_file_path "$1") || return 1
    record=$(generate_json_content "$@") || return 1
    ciip_report_scope
    (
        set -o pipefail
        {
            ciip_report_header "항목 진단 결과" "$CIIP_REPORT_CATEGORY" "$CIIP_REPORT_PLATFORM" &&
                printf '%s\n' "$record" | ciip_render_item
        } | ciip_write_new_report "${result_path}.txt"
    ) || return 1

    echo "${result_path}.txt"
}

# 문서 입력에서 추가한 마지막 줄바꿈만 제거하고 진술의 빈 줄은 보존한다.
ciip_load_statement() {
    local saved
    saved=$(cat && printf '.') || return 1
    saved=${saved%.}
    printf -v "$1" '%s' "${saved%$'\n'}"
}

ciip_statement_status() {
    if (( CIIP_INPUT_ENDED )); then
        if [[ -n "$CIIP_STATEMENT" ]]; then echo "입력 도중 종료"; else echo "입력 종료"; fi
    elif [[ -n "$CIIP_STATEMENT" ]]; then
        echo "답변"
    else
        echo "입력 건너뜀"
    fi
}

# 파일 기반 전수 보고서에서 검증이 끝난 단일 JSON 객체에 응답 상태를 기록한다.
ciip_record_file_statement_status() {
    local directory="$1" state="$3"
    CIIP_STATEMENT_STATE="$state" LC_ALL=C awk '
        BEGIN { state = ENVIRON["CIIP_STATEMENT_STATE"] }
        !written && /^[[:space:]]*\{/ {
            # 재점검 이력에서 객체 경계를 인식할 수 있도록 첫 줄을 보존한다.
            sub(/\{/, "{\n  \"operator_statement_status\": \"" state "\",")
            written=1
        }
        { print }
        END { if (!written) exit 1 }
    ' "$directory/output" > "$directory/annotated" || return 1
    mv "$directory/annotated" "$directory/output"
}

# RESULTS_JSON 배열과 TXT_FILE을 사용하는 전수 보고서의 후속 인터뷰.
ciip_record_batch_statements() {
    local fields state
    local index record question statement_json item_label
    local CIIP_STATEMENT="" CIIP_INPUT_ENDED=0
    local slot='"operator_statement": ""'
    for index in "${!RESULTS_JSON[@]}"; do
        record=${RESULTS_JSON[index]}
        # Keep an existing response state, including an explicit skip with no text.
        [[ "$record" != *'"operator_statement_status":'* ]] || continue
        [[ "$record" == *'"final_result": "MANUAL"'* && "$record" == *"$slot"* ]] || continue
        item_label=$(printf '%s\n' "$record" | sed -n 's/^  "item_id": "\([^"]*\)",$/\1/p')
        CIIP_STATEMENT=""
        state="미질문"
        if (( ! CIIP_INPUT_ENDED )); then
            question=$(printf '%s\n' "$record" | ciip_render_item summary) || question=""
            printf '%s\n' "$record" | ciip_show_item || :
            ciip_read_statement "[$item_label] $question"
            state=$(ciip_statement_status)
        fi
        statement_json=""
        if [[ -n "$CIIP_STATEMENT" ]]; then
            statement_json=$(escape_json_string "$CIIP_STATEMENT")
        fi
        printf -v fields '"operator_statement": "%s",\n  "operator_statement_status": "%s"' "$statement_json" "$state"
        # Bash cuts long strings in quadratic time, so awk replaces the empty answer.
        RESULTS_JSON[index]=$(CIIP_SLOT="$slot" CIIP_FIELDS="$fields" LC_ALL=C awk '
            !done && (at = index($0, ENVIRON["CIIP_SLOT"])) {
                $0 = substr($0, 1, at - 1) ENVIRON["CIIP_FIELDS"] substr($0, at + length(ENVIRON["CIIP_SLOT"]))
                done = 1
            }
            { print }
        ' <<< "$record") || return 1
    done
    ciip_rewrite_batch_text
}

# 수집 중에는 블록을 하나씩 덧붙여 두고, 질문이 끝나면 응답과 실패 항목을 넣어 다시 쓴다.
ciip_rewrite_batch_text() {
    [[ -n "${TXT_FILE:-}" && -f "${TXT_FILE:-}" ]] || return 0
    local record id failed=0 part="$TMPDIR/report.$RANDOM$RANDOM.part"
    local -a failures=(${FAILED_ITEMS[@]+"${FAILED_ITEMS[@]}"})
    (
        set -o pipefail
        umask 077
        set -C
        [[ ! -e "$part" && ! -L "$part" ]] || exit 1
        exec > "$part" || exit 1
        trap 'rm -f -- "$part"' EXIT
        {
            sed '/^상세 진단 결과$/q' "$TXT_FILE" || exit 1
            printf '%s\n' '-----------------------------------------------------------------'
            for record in ${RESULTS_JSON[@]+"${RESULTS_JSON[@]}"}; do
                id=$(printf '%s\n' "$record" | sed -n 's/^  "item_id": "\([^"]*\)",$/\1/p')
                while (( failed < ${#failures[@]} )) && [[ "${failures[failed]}" < "$id" ]]; do
                    printf '\n'; ciip_render_failed_item "${failures[failed]}" "진단 스크립트가 올바른 결과를 반환하지 않음"
                    failed=$((failed + 1))
                done
                printf '\n'
                printf '%s\n' "$record" | ciip_render_item || exit 1
            done
            while (( failed < ${#failures[@]} )); do
                printf '\n'; ciip_render_failed_item "${failures[failed]}" "진단 스크립트가 올바른 결과를 반환하지 않음"
                failed=$((failed + 1))
            done
        } | cat || exit 1
        mv -f -- "$part" "$TXT_FILE" || exit 1
        trap - EXIT
    )
}

# 자료 제출 전에도 같은 기록을 보여 주되 로그·이력·저장 상태는 건드리지 않는다.
ciip_preview_result() {
    ciip_prepare_result preview "$@" || :
}

save_dual_result() {
    ciip_prepare_result save "$@"
}

# Report-only lookups keep their own log. Whatever happens to that log, the verdict and
# the record of the commands behind it stay as they are.
#   if ciip_reference_begin; then <lookups>; ciip_reference_end; else <note 확인 불가>; fi
CIIP_REFERENCE_MAIN=""
CIIP_REFERENCE_LOST=0
# The variable is lost when this runs in a subshell, so leave an empty file too.
ciip_reference_lost() {
    CIIP_REFERENCE_LOST=1
    (: > "$CIIP_COMMAND_LOG.reference-lost") 2>/dev/null || :
}

ciip_reference_begin() {
    local ref="${CIIP_COMMAND_LOG:-}.ref"
    [[ -z "$CIIP_REFERENCE_MAIN" ]] || return 0
    (( !CIIP_TMP_FAILED )) || return 1
    # Without a command log nothing is recorded, so there is nothing to keep apart.
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    if [[ ! -f "$ref" ]] && ! (umask 077; set -C; : > "$ref" && : > "$ref.ok" && : > "$ref.text" &&
            : > "$ref.reason" && cat -- "$CIIP_COMMAND_LOG.submissions" > "$ref.submissions") 2>/dev/null; then
        ciip_system rm -f -- "$ref" "$ref".* || :
        ciip_reference_lost
        return 1
    fi
    CIIP_REFERENCE_MAIN="$CIIP_COMMAND_LOG"
    CIIP_COMMAND_LOG="$ref"
}

ciip_reference_end() {
    [[ -n "$CIIP_REFERENCE_MAIN" ]] || return 0
    local ref="$CIIP_COMMAND_LOG"
    CIIP_COMMAND_LOG="$CIIP_REFERENCE_MAIN"
    CIIP_REFERENCE_MAIN=""
    if [[ -f "$ref.failed" || ! -f "$ref.ok" ]]; then
        # Give the space back before the report itself is written.
        ciip_system rm -f -- "$ref" "$ref".* || :
        ciip_reference_lost
    fi
    return 0
}

ciip_prepare_result() {
    local result_mode="$1"
    shift
    ciip_reference_end
    local statement_status="" statement_status_json=""
    local CIIP_STATEMENT="${13:-}" inspection_id inspection_sequence=1 previous_id="" previous_json=null previous
    [[ "$result_mode" == preview ]] || LAST_SAVED_ITEM_ID=""
    local linux_runtime_state="${service_state:-}"
    # Collect the web service query before consuming and clearing the command log.
    local service_state="" service_state_json=""
    if [[ -f "${SCRIPT_DIR:-.}/lib/web_service_state.sh" ]] && source "${SCRIPT_DIR:-.}/lib/web_service_state.sh"; then
        service_state=$(ciip_web_state) || service_state=""
    fi
    if (( CIIP_TMP_FAILED )); then
        set -- "$1" "$2" "수동진단" MANUAL \
            "임시 저장 공간을 준비하지 못해 조회 결과를 확인하지 못했습니다." \
            "- 조회 결과: 확인 불가 (임시 저장 실패)" "실행 명령 기록 불가" "${@:8}"
    fi
    # A script that records its commands reports them instead of a fixed label.
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        if [[ -f "$CIIP_COMMAND_LOG.failed" ||
              ( -n "${CIIP_COMMAND_DIR:-}" && ! -f "$CIIP_COMMAND_LOG.ok" ) ]]; then
            set -- "$1" "$2" "수동진단" MANUAL \
                "임시 저장 공간 부족 또는 출력 전달 실패로 조회 결과를 확인하지 못했습니다." \
                "- 조회 결과: 확인 불가 (임시 저장 또는 출력 전달 실패)" "${@:7}"
        fi
        # Linux 참고 조회는 판정과 기존 명령 기록의 성공 여부를 확정한 뒤에만 실행한다.
        if [[ "$result_mode" == save && "$1" == U-* ]]; then
            if [[ -f "${SCRIPT_DIR:-.}/lib/linux_reference.sh" ]] && source "${SCRIPT_DIR:-.}/lib/linux_reference.sh"; then
                local linux_notes
                if ciip_reference_begin; then
                    linux_notes=$(linux_reference "$1" "$6" </dev/null 2>/dev/null) || linux_notes="- 참고 자료: 확인 불가"
                    ciip_reference_end
                else
                    linux_notes="- 참고 자료: 확인 불가 (임시 저장 실패)"
                fi
                if [[ -n "$linux_notes" ]]; then
                    set -- "${@:1:5}" "$6"$'\n'"$linux_notes" "${@:7}"
                fi
            fi
        fi
        local reference_log=""
        if [[ -f "$CIIP_COMMAND_LOG.ref.raw" ]]; then reference_log="$CIIP_COMMAND_LOG.ref"; fi
        if { (( CIIP_REFERENCE_LOST )) || [[ -f "$CIIP_COMMAND_LOG.reference-lost" ]]; } && [[ -f "$CIIP_COMMAND_LOG.ok" ]]; then
            set -- "${@:1:5}" "$6"$'\n'"- 참고 조회 기록: 확인 불가 (임시 저장 실패)" "${@:7}"
        fi
        if [[ -f "$CIIP_COMMAND_LOG.raw" || -n "$reference_log" ]]; then
            local raw_output newline=$'\n'
            raw_output=$(cat -- "$CIIP_COMMAND_LOG.text" ${reference_log:+"$reference_log.text"})
            if [[ -f "$CIIP_COMMAND_LOG" ]]; then
                set -- "${@:1:6}" "$(cat -- "$CIIP_COMMAND_LOG" ${reference_log:+"$reference_log"})" "${@:8}"
            fi
            set -- "${@:1:5}" "$6${newline}${newline}[원본 출력]${newline}${raw_output}" "${@:7}"
        elif [[ -f "$CIIP_COMMAND_LOG" ]]; then
            set -- "${@:1:6}" "$(command_report "" "$result_mode")" "${@:8}"
        fi
        [[ "$result_mode" == preview ]] || command_log_clear
    elif [[ -z "${7:-}" ]]; then
        set -- "${@:1:6}" "$(command_report)" "${@:8}"
    fi
    if [[ "$result_mode" == preview ]]; then
        inspection_id=preview
        generate_json_content "$@" | ciip_show_item
        return
    fi
    inspection_id=$(new_inspection_id) || return 1
    previous=""
    if [[ "${CIIP_HISTORY_UNSCOPED:-0}" != 1 ]]; then
        previous=$(previous_inspection "$(get_hostname)" "$1" "${SCRIPT_DIR:-.}/${RESULT_DIR_BASE}") || return 1
    fi
    if [[ -n "$previous" ]]; then
        inspection_sequence=$(( ${previous%%$'\t'*} + 1 ))
        previous_id=${previous#*$'\t'}
        previous_json="\"$(escape_json_string "$previous_id")\""
    fi
    LAST_INSPECTION_ID="$inspection_id"
    if [[ -n "$service_state" ]]; then
        printf -v service_state_json '\n  "service_state": "%s",' "$(escape_json_string "$service_state")"
    fi
    if ! is_runall_mode && [[ "$4" == MANUAL || -n "$CIIP_STATEMENT" ]]; then
        local CIIP_INPUT_ENDED=0
        if [[ -z "$CIIP_STATEMENT" ]]; then
            if [[ "${CIIP_SKIP_PREVIEW:-0}" != 1 ]]; then
                generate_json_content "$@" | ciip_show_item || :
            fi
            ciip_read_statement "[$1] $2 — $5"
        elif [[ "${14:-0}" == 1 ]]; then
            # Only an interruption of this saved answer counts, not EOF on a later field.
            CIIP_INPUT_ENDED=1
        fi
        statement_status=$(ciip_statement_status)
        printf -v statement_status_json '\n  "operator_statement_status": "%s",' "$statement_status"
    fi
    # Run-all 모드: JSON만 stdout로 직접 출력 (변수 할당 없이)
    if is_runall_mode; then
        if [[ "$4" == MANUAL && -z "$CIIP_STATEMENT" ]]; then CIIP_STATEMENT="${CIIP_BATCH_STATEMENT:-}"; fi
        save_json_result "$@" || return $?
    else
        # History reads JSON, so publish it only after the TXT has finished.
        local text_path
        text_path=$(save_text_result "$@") || return 1
        if ! save_json_result "$@" >/dev/null; then
            rm -- "$text_path"
            return 1
        fi
        echo ""
        cat "${text_path}" || return $?
    fi
    LAST_SAVED_ITEM_ID="$1"
    LAST_SAVED_VERDICT="$4"
}

verify_result_saved() {
    local item_id="$1"
    # Run-all 모드: 파일 확인 건너뜀
    if is_runall_mode; then
        return 0
    fi

    # 개별 실행 모드: 파일 존재 확인
    local result_path
    result_path=$(create_result_file_path "${item_id}") || exit 1
    if [ ! -f "${result_path}.json" ] || [ ! -f "${result_path}.txt" ]; then
        echo "❌ 치명적 오류: 결과 파일 생성 실패" >&2
        echo "예상 경로: ${result_path}" >&2
        exit 1
    fi
    echo ""
    echo "결과 파일 저장 확인: ${result_path}.{json,txt}"
    echo ""

}

show_diagnosis_start() {
    local item_id="$1"
    local item_name="$2"

    echo "===================================================================" >&2
    echo "진단 시작: ${item_id} - ${item_name}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

show_diagnosis_complete() {
    local item_id="$1"
    local result="$2"
    if [[ -n "$LAST_SAVED_ITEM_ID" && "$LAST_SAVED_ITEM_ID" == "$item_id" ]]; then
        result="$LAST_SAVED_VERDICT"
    fi

    echo "===================================================================" >&2
    echo "진단 완료: ${item_id} - 결과: ${result}" >&2
    echo "시간: $(date '+%Y-%m-%d %H:%M:%S')" >&2
    echo "===================================================================" >&2
}

init_runall_text_file() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"

    local hostname=$(get_hostname)
    local timestamp
    timestamp=$(new_inspection_id) || return 1
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/${RESULT_DIR_BASE}/${date_suffix}"

    # 결과 디렉토리 생성
    make_report_directory "${result_dir}" || return 1

    # 텍스트 파일 경로 설정 (전역 변수)
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    TXT_FILE="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.txt"

    # 헤더 생성
    {
        ciip_report_header "전체 항목 진단 결과" "$category" "$platform"
        printf '%s\n상세 진단 결과\n%s\n' \
            '-----------------------------------------------------------------' \
            '-----------------------------------------------------------------'
    } | ciip_write_new_report "${TXT_FILE}" || return 1

    # TXT_FILE 전역 변수 설정 (호출자에게 반환)
    printf '%s' "${TXT_FILE}"
}

append_runall_text_result() (
    umask go-rwx
    set -o pipefail
    { printf '\n'; printf '%s\n' "$1" | ciip_render_item; } >> "$2"
)

create_runall_aggregated_results() {
    local category="$1"
    local platform="$2"
    local script_dir="$3"
    local total_items="$4"
    shift 4

    local failed_ids=()
    if [[ "${1:-}" == "--failed-items" ]]; then
        shift
        while (( $# )) && [[ "$1" != "--" ]]; do
            [[ "$1" =~ ^[A-Z][A-Z0-9]*-[0-9]{2}$ ]] || return 1
            failed_ids+=("$1")
            shift
        done
        [[ "${1:-}" == "--" ]] || return 1
        shift
    fi

    local results_json_array=()

    # 실제로는 RESULTS_JSON의 각 항목에서 final_result를 확인하여 분류
    local good_items_array=()  # 양호 (GOOD)
    local vuln_items_array=()  # 취약 (VULNERABLE)
    local manual_items_array=() # 수동진단 (MANUAL)
    local na_items_array=()
    local error_items_array=(${failed_ids[@]+"${failed_ids[@]}"})

    for json_obj in "$@"; do
        # JSON 파싱
        local item_id=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -n 's/^[[:space:]]*"item_id":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || echo "")
        local final_result=$(printf '%s\n' "$json_obj" 2>/dev/null | sed -n 's/^[[:space:]]*"final_result":[[:space:]]*"\([^"]*\)".*/\1/p' | head -1 || echo "")

        results_json_array+=("$json_obj")

        # final_result에 따라 분류
        case "$final_result" in
            "GOOD")
                good_items_array+=("$item_id")
                ;;
            "VULNERABLE")
                vuln_items_array+=("$item_id")
                ;;
            "MANUAL")
                manual_items_array+=("$item_id")
                ;;
            "N/A")
                na_items_array+=("$item_id")
                ;;
            *)
                error_items_array+=("$item_id")
                ;;
        esac
    done

    local good_count=${#good_items_array[@]}
    local vuln_count=${#vuln_items_array[@]}
    local manual_count=${#manual_items_array[@]}
    local na_count=${#na_items_array[@]}
    local error_count=${#error_items_array[@]}
    local total_count=$((good_count + vuln_count + manual_count + na_count + error_count))
    if (( total_count < total_items )); then
        error_count=$((error_count + total_items - total_count))
    fi

    local hostname=$(get_hostname)
    local timestamp=$(date +%Y%m%d_%H%M%S)
    local date_suffix=$(date +%Y%m%d)
    local result_dir="${script_dir}/${RESULT_DIR_BASE}/${date_suffix}"

    # 결과 디렉토리 생성
    make_report_directory "${result_dir}" || return 1

    # 통계를 텍스트 파일에 append
    if [ -n "${TXT_FILE:-}" ] && [ -f "${TXT_FILE}" ]; then
        {
            local verdict_id
            for verdict_id in ${good_items_array[@]+"${good_items_array[@]}"}; do echo "$verdict_id GOOD"; done
            for verdict_id in ${vuln_items_array[@]+"${vuln_items_array[@]}"}; do echo "$verdict_id VULNERABLE"; done
            for verdict_id in ${manual_items_array[@]+"${manual_items_array[@]}"}; do echo "$verdict_id MANUAL"; done
            for verdict_id in ${na_items_array[@]+"${na_items_array[@]}"}; do echo "$verdict_id N/A"; done
            for verdict_id in ${error_items_array[@]+"${error_items_array[@]}"}; do echo "$verdict_id ERROR"; done
        } | ciip_report_statistics "$total_items" >> "${TXT_FILE}" || return 1
        echo "📄 통합 텍스트 결과 완료: ${TXT_FILE}"
    fi

    # JSON 통합 결과 생성
    local normalized_category="${category// /_}"  # 공백을 언더스코어로 변환
    local json_file
    if [[ -n "${TXT_FILE:-}" ]]; then
        json_file="${TXT_FILE%.txt}.json"
    else
        timestamp=$(new_inspection_id) || return 1
        json_file="${result_dir}/${hostname}_${normalized_category}_${platform}_all_results_${timestamp}.json"
    fi

    # 최종 JSON 생성
    (
        umask go-rwx
        set -C
        exec > "$json_file" || exit 1
        # Preserve the path even if Bash 3.2 unwinds locals before EXIT.
        local cleanup
        printf -v cleanup 'rm -- %q' "$json_file"
        trap "$cleanup" EXIT
        echo "{"
        echo "  \"category\": \"${category}\","
        echo "  \"platform\": \"${platform}\","
        echo '  "runtime": "sh",'
        echo "  \"total_items\": ${total_items},"
        echo "  \"good_items\": ${good_count},"
        echo "  \"vulnerable_items\": ${vuln_count},"
        echo "  \"manual_items\": ${manual_count},"
        echo "  \"not_applicable_items\": ${na_count},"
        echo "  \"error_items\": ${error_count},"
        echo "  \"timestamp\": \"$(result_timestamp)\","
        echo "  \"hostname\": \"${hostname}\","
        if [[ -n "${CIIP_REPORT_INSTANCE:-}" ]]; then
            printf '  "instance": "%s",\n' "$(escape_json_string "$CIIP_REPORT_INSTANCE")"
        fi
        if (( ${#failed_ids[@]} )); then
            echo '  "execution_errors": ['
            local index
            for ((index=0; index<${#failed_ids[@]}; index++)); do
                (( index == 0 )) || printf ',\n'
                printf '    {"item_id":"%s","reason":"check failed or returned no valid result"}' "${failed_ids[index]}"
            done
            printf '\n  ],\n'
        elif [[ "${WEB_STRICT_BATCH:-0}" == 1 ]]; then
            echo '  "execution_errors": [],'
        fi
        echo "  \"items\": ["
        local first=true
        for json_obj in ${results_json_array[@]+"${results_json_array[@]}"}; do
            if [ "$first" = true ]; then
                first=false
            else
                echo ","
            fi
            printf '%s\n' "$json_obj" | sed 's/^/    /' || exit 1
        done
        echo ""
        echo "  ]"
        echo "}" || exit 1
        trap - EXIT
    ) || return 1

    REPORT_PATH="$json_file"
    echo "📊 통합 JSON 결과 저장: ${json_file}"
}

CIIP_COMMAND_LOG=""
CIIP_COMMAND_DIR=""
CIIP_COMMAND_OWNER=""
# A runner must wait in its own shell so a signal to the runner alone can
# interrupt wait. Only the one background job gets a separate process group.
ciip_run_item() {
    local _item_dir="$TMPDIR/item.$$.$RANDOM$RANDOM" _item_pending=0 _item_pid="" _item_rc=0
    local _item_monitor=0
    [[ $- != *m* ]] || _item_monitor=1
    (umask 077; command -p mkdir "$_item_dir") && ciip_private_dir "$_item_dir" || return 125
    trap '_item_pending=130' INT
    trap '_item_pending=143' TERM
    trap '_item_pending=129' HUP
    {
        set -m
        (set +m; export CIIP_COMMAND_PARENT="$_item_dir" TMPDIR="$_item_dir"; "$@") </dev/null &
        _item_pid=$!
        (( _item_monitor )) || set +m
        if (( !_item_pending )); then wait "$_item_pid" || _item_rc=$?; fi
        if (( _item_pending )); then
            kill -KILL -- "-$_item_pid" 2>/dev/null || :
            wait "$_item_pid" 2>/dev/null || :
        fi
    } 2>/dev/null
    ciip_system rm -rf -- "$_item_dir" || :
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    (( !_item_pending )) || exit "$_item_pending"
    return "$_item_rc"
}

ciip_unix_script() {
    UNIX_RUNALL_MODE=1 bash "$@" </dev/null 2>&1
}

ciip_unix_record() {
    local output="$TMPDIR/item-output"
    ciip_run_item ciip_unix_script "$@" > "$output" || return $?
    json_output=$(awk '
        done {next}
        /^[{]/ {depth++}
        depth {print}
        depth && /^[}]/ {if (--depth == 0) done=1}
    ' "$output")
}

# Report `command` field and raw output: what actually ran. Collectors often run inside
# $(...), so private temporary files carry the record back to the caller.
#   $CIIP_COMMAND_LOG       commands
#   $CIIP_COMMAND_LOG.text  commands with their unedited output, in run order
#   $CIIP_COMMAND_LOG.raw   present once a collector recorded its output
command_log_start() {
    local dir="" prefix previous pending=0
    local old_int old_term old_hup
    command_log_clear
    CIIP_COMMAND_LOG=""
    (( !CIIP_TMP_FAILED )) || return 0
    # A caller may change TMPDIR after sourcing this file. Keep creation and
    # cleanup anchored to the same private directory.
    export TMPDIR="$CIIP_TMP_RUN"
    prefix="$CIIP_TMP_RUN/ciip-command.$$.$RANDOM$RANDOM"
    # Defer interruption until the directory returned by mktemp has an owner.
    old_int=$(trap -p INT); old_term=$(trap -p TERM); old_hup=$(trap -p HUP)
    trap 'pending=130' INT
    trap 'pending=143' TERM
    trap 'pending=129' HUP
    if ! dir=$(umask 077; mktemp -d "$prefix.XXXXXXXX" 2>/dev/null) ||
       [[ "$dir" != "$prefix."???????? ]] || ! ciip_private_dir "$dir"; then
        # AIX may lack mktemp and HP-UX may only print a name. Never adopt it.
        dir="$prefix.$RANDOM$RANDOM"
        (umask 077; command -p mkdir "$dir") 2>/dev/null && ciip_private_dir "$dir" || dir=""
    fi
    if [[ -n "$dir" ]]; then
        CIIP_COMMAND_OWNER="owner.$$.$RANDOM$RANDOM"
        if (umask 077; set -C; : > "$dir/$CIIP_COMMAND_OWNER") 2>/dev/null; then
            CIIP_COMMAND_DIR=$dir
            CIIP_COMMAND_LOG="$dir/log"
            if ! (umask 077; set -C; : > "$dir/log" && : > "$dir/log.ok" &&
                  : > "$dir/log.text" && : > "$dir/log.reason" && : > "$dir/log.submissions" && : > "$dir/log.material") 2>/dev/null; then
                command_log_clear
            elif [[ -d /proc/self/fd && ! -L /proc/self/fd/8 ]] &&
                 mkfifo -m 600 "$dir/log.gate" 2>/dev/null && [[ -p "$dir/log.gate" ]]; then
                # Linux supports opening both ends of a FIFO. Keep one token
                # across subshells, without taking a descriptor already in use.
                if { exec 8<> "$dir/log.gate"; } 2>/dev/null; then printf . >&8; fi
            fi
        else
            ciip_system rmdir "$dir" 2>/dev/null || :
        fi
    fi
    [[ -n "$CIIP_COMMAND_LOG" ]] || CIIP_TMP_FAILED=1
    previous=$(trap -p EXIT)
    if [[ "$previous" != *ciip_finish_command_log* ]]; then
        # Decode only Bash's own quoted trap declaration, never a path or command argument.
        if [[ -n "$previous" ]]; then
            eval "set -- ${previous#trap -- }"
            # Both branches enter the old trap with the original $? even under set -e.
            previous="${1:-:}"$'\n'
            trap 'if ciip_finish_command_log "$?"; then
'"${previous}"'else
'"${previous}"'fi' EXIT
        else
            trap 'ciip_finish_command_log 0' EXIT
        fi
    fi
    if [[ -n "$old_int" ]]; then eval "$old_int"; else trap 'exit 130' INT; fi
    if [[ -n "$old_term" ]]; then eval "$old_term"; else trap 'exit 143' TERM; fi
    if [[ -n "$old_hup" ]]; then eval "$old_hup"; else trap 'exit 129' HUP; fi
    (( ! pending )) || exit "$pending"
}

ciip_finish_command_log() {
    command_log_clear
    ciip_tmp_cleanup
    return "$1"
}

command_log_clear() {
    local dir="${CIIP_COMMAND_DIR:-}" owner="${CIIP_COMMAND_OWNER:-}"
    if [[ "$dir" == "$CIIP_TMP_RUN"/ciip-command.$$.* &&
          "$owner" == owner.$$.* && -f "$dir/$owner" && ! -L "$dir/$owner" ]] && ciip_private_dir "$dir"; then
        if [[ -p "$dir/log.gate" && "$dir/log.gate" -ef /proc/self/fd/8 ]]; then exec 8>&-; fi
        ciip_system rm -rf -- "$dir" || return 0
    fi
    CIIP_COMMAND_LOG=""
    CIIP_COMMAND_DIR=""
    CIIP_COMMAND_OWNER=""
    CIIP_REFERENCE_MAIN=""
    CIIP_REFERENCE_LOST=0
}

# Losing the preallocated marker also signals failure on a full filesystem.
command_log_failed() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    ciip_system mv -f -- "$CIIP_COMMAND_LOG.ok" "$CIIP_COMMAND_LOG.failed" 2>/dev/null ||
        { ciip_system rm -f -- "$CIIP_COMMAND_LOG.ok" || :; (umask 077; : >> "$CIIP_COMMAND_LOG.failed") 2>/dev/null || :; }
}

# Process substitutions can write concurrently. Create a regular lock file
# exclusively so command_log_clear also removes a dead writer's lock.
command_log_lock() {
    local attempts=0 token
    if [[ -p "$CIIP_COMMAND_LOG.gate" && "$CIIP_COMMAND_LOG.gate" -ef /proc/self/fd/8 ]]; then
        IFS= read -r -u 8 -n 1 -t 1 token && return 0
        # A killed writer may have taken the token. Keep this record too.
        printf . >&8 || :
        return 1
    fi
    while (( attempts < 50 )); do
        (umask 077; set -C; : > "$CIIP_COMMAND_LOG.lock") 2>/dev/null && return 0
        attempts=$((attempts + 1))
        # Some older sleep implementations accept only integral seconds.
        sleep 0.01 2>/dev/null || continue
    done
    # Keep the evidence even if a dead writer left its lock behind.
    return 1
}

command_log_unlock() {
    if [[ -p "$CIIP_COMMAND_LOG.gate" && "$CIIP_COMMAND_LOG.gate" -ef /proc/self/fd/8 ]]; then
        printf . >&8 || :
    else
        ciip_system rm -f -- "$CIIP_COMMAND_LOG.lock" || :
    fi
}

# Record one command immediately before running it. Never changes the outcome.
# Collectors that can keep their output use command_exec or command_raw instead.
command_ran() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local entry="${1//$'\n'/ }" locked=0
    entry="${entry//[[:cntrl:]]/?}"
    command_log_lock && locked=1
    printf '%s\n' "$entry" 2>/dev/null >> "$CIIP_COMMAND_LOG" || command_log_failed
    printf '$ %s\n(원본 출력 기록 없음)\n\n' "$entry" 2>/dev/null >> "$CIIP_COMMAND_LOG.text" || command_log_failed
    (( ! locked )) || command_log_unlock
}

# Quote one argument so the shown command can be read back unambiguously.
command_quote() {
    local _cq_rest="$1" _cq_done=""
    if [[ -z "$_cq_rest" || "$_cq_rest" == *[!A-Za-z0-9_./:=,@%+-]* ]]; then
        while [[ "$_cq_rest" == *\'* ]]; do
            _cq_done+="${_cq_rest%%\'*}'\\''"
            _cq_rest="${_cq_rest#*\'}"
        done
        _cq_rest="'$_cq_done$_cq_rest'"
    fi
    if [[ -n "${2:-}" ]]; then printf -v "$2" '%s' "$_cq_rest"; else printf '%s' "$_cq_rest"; fi
}

# command_raw <command as run> <file holding its stdout> <exit status>
command_raw() {
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local locked=0
    command_log_lock && locked=1
    {
        printf '%s\n' "$1" >> "$CIIP_COMMAND_LOG" || command_log_failed
        [[ -f "$CIIP_COMMAND_LOG.raw" ]] || (umask 077; : >> "$CIIP_COMMAND_LOG.raw") || command_log_failed
        {
            printf '$ %s\n' "$1" || command_log_failed
            if [[ -s "$2" ]]; then
                # NUL-separated records become lines; nothing else is changed.
                LC_ALL=C tr '\000' '\n' < "$2" || command_log_failed
                [[ -z "$(tail -c 1 "$2" | tr '\000' '\n')" ]] || printf '\n' || command_log_failed
                [[ "$3" == 0 ]] || printf '(종료코드 %s)\n' "$3" || command_log_failed
            else
                printf '(출력 없음, 종료코드 %s)\n' "$3" || command_log_failed
            fi
            printf '\n'
        } >> "$CIIP_COMMAND_LOG.text" || command_log_failed
    } 2>/dev/null
    (( ! locked )) || command_log_unlock
}

# command_exec [NAME=value ...] command args...
# Run a collector, pass its stdout and exit status through, and record both with the
# arguments it received.
command_exec() {
    ciip_exec_with_display "" "" "$@"
}

# command_value [NAME=value ...] command args...
# Short text only. Use command_exec for NUL bytes or large output. A final
# sentinel prevents command substitution from discarding trailing newlines.
command_value() {
    local _cv_label="" _cv_arg _cv_q _cv_value _cv_rc=0
    local -a _cv_env=()
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do
        command_quote "${1#*=}" _cv_q
        _cv_label+="${1%%=*}=$_cv_q "
        _cv_env+=("$1")
        shift
    done
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]]; then
        (( ! ${#_cv_env[@]} )) || { (export "${_cv_env[@]}"; "$@"); return; }
        "$@"
        return
    fi
    for _cv_arg in "$@"; do
        command_quote "$_cv_arg" _cv_q
        _cv_label+="$_cv_q "
    done
    _cv_label=${_cv_label% }
    _cv_value=$(
        (( ! ${#_cv_env[@]} )) || export "${_cv_env[@]}"
        "$@" || _cv_rc=$?
        printf .
        exit "$_cv_rc"
    ) || _cv_rc=$?
    _cv_value=${_cv_value%.}
    ciip_text_record "$_cv_label" "$_cv_value" "$_cv_rc" || return 125
    printf '%s' "$_cv_value" || { command_log_failed; return 125; }
    return "$_cv_rc"
}

ciip_text_record() {
    local _cv_label="$1" _cv_value="$2" _cv_rc="$3" _cv_locked=0 _cv_failed=0
    command_log_lock && _cv_locked=1
    {
        printf '%s\n' "$_cv_label" >> "$CIIP_COMMAND_LOG" || _cv_failed=1
        [[ -f "$CIIP_COMMAND_LOG.raw" ]] || (umask 077; : >> "$CIIP_COMMAND_LOG.raw") || _cv_failed=1
        if [[ -n "$_cv_value" ]]; then
            local _cv_tail=""
            [[ "$_cv_value" == *$'\n' ]] || _cv_tail=$'\n'
            (( !_cv_rc )) || _cv_tail+="(종료코드 $_cv_rc)"$'\n'
            printf '$ %s\n%s%s\n' "$_cv_label" "$_cv_value" "$_cv_tail"
        else
            printf '$ %s\n(출력 없음, 종료코드 %s)\n\n' "$_cv_label" "$_cv_rc"
        fi >> "$CIIP_COMMAND_LOG.text" || _cv_failed=1
    } 2>/dev/null
    (( !_cv_locked )) || command_log_unlock
    if (( _cv_failed )); then command_log_failed; return 125; fi
    return 0
}

# Display-only annotations never become arguments or environment assignments.
ciip_exec_with_display() {
    ciip_capture_command "" "$@"
}

# Run a pipeline function directly. Its printable command is never evaluated.
command_pipeline() {
    local display="$1"
    shift
    ciip_capture_command "$display" "" "" "$@"
}

ciip_capture_command() {
    local _cx_label="$1" _cx_prefix="$2" _cx_suffix="$3"
    shift 3
    local _cx_shown="" _cx_arg _cx_out="" _cx_rc=0 _cx_quoted
    local -a _cx_env=() _cx_status=()
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do
        command_quote "${1#*=}" _cx_quoted
        _cx_shown+="${1%%=*}=$_cx_quoted "
        _cx_env+=("$1")
        shift
    done
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        _cx_out="$CIIP_COMMAND_LOG.${BASHPID:-$$}.$RANDOM$RANDOM"
        if ! (umask 077; set -C; : > "$_cx_out" && : > "$_cx_out.err") 2>/dev/null; then
            command_log_failed
            return 125
        fi
    fi
    if [[ -z "$_cx_out" ]]; then
        (( ! ${#_cx_env[@]} )) || { (export "${_cx_env[@]}"; "$@"); return; }
        "$@"
        return
    fi
    if [[ -z "$_cx_label" ]]; then
        for _cx_arg in "$@"; do
            command_quote "$_cx_arg" _cx_quoted
            _cx_shown+="$_cx_quoted "
        done
        _cx_label="$_cx_prefix${_cx_shown% }$_cx_suffix"
    fi
    # stdout stays a pipe, as in $(...): find must not see /dev/stdout as a regular file.
    # The pipeline's subshell keeps the caller's locale and variables unchanged.
    { (( ! ${#_cx_env[@]} )) || export "${_cx_env[@]}"; "$@"; } | cat > "$_cx_out" &&
        _cx_status=("${PIPESTATUS[@]}") || _cx_status=("${PIPESTATUS[@]}")
    _cx_rc=${_cx_status[0]}
    if (( _cx_status[1] != 0 )); then
        ciip_system rm -f -- "$_cx_out" "$_cx_out.err" || :
        command_log_failed
        return 125
    fi
    ciip_replay_output "$_cx_label" "$_cx_out" "$_cx_rc" || _cx_rc=$?
    ciip_system rm -f -- "$_cx_out" "$_cx_out.err" || :
    return "$_cx_rc"
}

ciip_replay_output() {
    local _cx_label="$1" _cx_out="$2" _cx_rc="$3"
    # Only EOF before the NUL delimiter and byte limit permits text replay.
    # Never put binary or arbitrarily large output in a shell variable.
    local _cx_replay=0 _cx_text="" _cx_read=125
    if [[ ! -f "$_cx_out" || -L "$_cx_out" ]] || ! {
        _cx_read=0
        LC_ALL=C IFS= read -r -d '' -n 65537 _cx_text || _cx_read=$?
    } 2>"$_cx_out.err" < "$_cx_out" || [[ -s "$_cx_out.err" ]] || (( _cx_read > 1 )); then
        command_log_failed
        return 125
    fi
    if (( _cx_read == 1 )); then
        ciip_text_record "$_cx_label" "$_cx_text" "$_cx_rc" || :
        printf '%s' "$_cx_text" || _cx_replay=$?
    else
        command_raw "$_cx_label" "$_cx_out" "$_cx_rc"
        cat -- "$_cx_out" || _cx_replay=$?
    fi
    if (( _cx_replay != 0 && _cx_replay != 141 )); then
        command_log_failed
        return 125
    fi
    return "$_cx_rc"
}

ciip_postconf_filter() (
    set -o pipefail
    if [[ "$1" == banner ]]; then
        postconf -P 2>/dev/null | awk "$2"
    else
        LC_ALL=C postconf -P 2>/dev/null | awk "$2"
    fi
)

command_postconf_overrides() {
    local filter prefix="LC_ALL=C"
    case "$1" in
        relay) filter='/^[^[:space:]\/=]+\/[^[:space:]\/=]+\/(smtpd_relay_restrictions|smtpd_recipient_restrictions|mynetworks|relay_domains)[[:space:]]*=/' ;;
        vrfy) filter='/^[^[:space:]\/=]+\/[^[:space:]\/=]+\/disable_vrfy_command[[:space:]]*=/' ;;
        banner) prefix=""; filter='/\/smtpd_banner[[:space:]]*=/' ;;
        *) return 2 ;;
    esac
    command_pipeline "${prefix:+$prefix }postconf -P | awk $(command_quote "$filter")" ciip_postconf_filter "$1" "$filter"
}

# command_read [-0] <file>
# Record a file that a Bash loop reads itself. -0 is for NUL-separated files.
command_read() {
    local _cr_out
    local -a _cr_status
    [[ "$1" != -0 ]] || shift
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    _cr_out="$CIIP_COMMAND_LOG.${BASHPID:-$$}.$RANDOM$RANDOM"
    (umask 077; set -C; : > "$_cr_out") 2>/dev/null || { command_log_failed; return 0; }
    # Copied first because /proc files report a size of zero.
    cat -- "$1" 2>/dev/null | cat 2>/dev/null > "$_cr_out" &&
        _cr_status=("${PIPESTATUS[@]}") || _cr_status=("${PIPESTATUS[@]}")
    (( _cr_status[1] == 0 )) || command_log_failed
    command_raw "cat -- $(command_quote "$1")" "$_cr_out" "${_cr_status[0]}"
    ciip_system rm -f -- "$_cr_out" || true
}

# command_read_files <file>...
# Put the whole text of each readable file in the raw output once, for a check that
# otherwise prints only counts, names or line numbers from it. The verdict does not use
# this copy, so it goes to the reference log and a failed write cannot change the verdict.
command_read_files() {
    local _cf_file _cf_line _cf_seen _cf_log _cf_name
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    local _cf_own=0
    if [[ -z "$CIIP_REFERENCE_MAIN" ]]; then
        if ! ciip_reference_begin; then return 0; fi
        _cf_own=1
    fi
    for _cf_file in "$@"; do
        [[ -f "$_cf_file" && -r "$_cf_file" ]] || continue
        _cf_seen=0
        command_quote "$_cf_file" _cf_name
        for _cf_log in "$CIIP_COMMAND_LOG" "${CIIP_REFERENCE_MAIN:-}"; do
            [[ -n "$_cf_log" && -f "$_cf_log" ]] || continue
            while IFS= read -r _cf_line; do
                [[ "$_cf_line" != "cat -- $_cf_name" ]] || { _cf_seen=1; break; }
            done < "$_cf_log"
        done
        (( _cf_seen )) || command_read "$_cf_file"
    done
    if (( _cf_own )); then ciip_reference_end; fi
}

# ciip_first_rows <text> [header lines]
# Print at most 20 rows after the header lines. The raw output keeps every row.
ciip_first_rows() {
    local _fr_head="${2:-0}" _fr_count=0 _fr_line
    while IFS= read -r _fr_line; do
        _fr_count=$((_fr_count + 1))
        (( _fr_count <= _fr_head + 20 )) || continue
        (( _fr_count == 1 )) || printf '\n'
        printf '%s' "$_fr_line"
    done <<< "$1"
    (( _fr_count <= _fr_head + 20 )) || printf '\n  총 %d행 (앞 20행만 표시, 나머지 생략)' "$((_fr_count - _fr_head))"
}

# command_processes [proc root] [comm|stat]
# Record the process names or states that a Bash loop reads from /proc.
command_processes() {
    local _cp_root="${1:-/proc}" _cp_entry="${2:-comm}" _cp_out _cp_file _cp_name _cp_rc=1
    [[ -n "${CIIP_COMMAND_LOG:-}" ]] || return 0
    _cp_out="$CIIP_COMMAND_LOG.${BASHPID:-$$}.$RANDOM$RANDOM"
    (umask 077; set -C; : > "$_cp_out") 2>/dev/null || return 0
    for _cp_file in "$_cp_root"/[0-9]*/"$_cp_entry"; do
        { IFS= read -r _cp_name < "$_cp_file"; } 2>/dev/null || continue
        printf '%s: %s\n' "$_cp_file" "$_cp_name"
        _cp_rc=0
    done >> "$_cp_out"
    command_raw "for _cp_file in $(command_quote "$_cp_root")/[0-9]*/$(command_quote "$_cp_entry"); do { IFS= read -r _cp_name < \"\$_cp_file\"; } 2>/dev/null || continue; printf '%s: %s\\n' \"\$_cp_file\" \"\$_cp_name\"; _cp_rc=0; done" "$_cp_out" "$_cp_rc"
    ciip_system rm -f -- "$_cp_out" || true
}

# Say why a branch had nothing to run. Ignored when a command was recorded.
command_none() {
    [[ -z "${CIIP_COMMAND_LOG:-}" ]] || printf '%s\n' "$1" > "$CIIP_COMMAND_LOG.reason" 2>/dev/null || true
}

# Print the recorded commands once each, or why nothing ran. Call once, when saving.
command_report() {
    local line all="" reason="${1:-수집 명령을 실행하지 않음}"
    if [[ -z "${CIIP_COMMAND_LOG:-}" || ! -r "${CIIP_COMMAND_LOG:-}" ]]; then
        printf '실행 명령 기록 불가'
        return 0
    fi
    if ! all=$(LC_ALL=C awk 'length && !seen[$0]++ { printf "%s%s", sep, $0; sep="; " }' "$CIIP_COMMAND_LOG" 2>/dev/null); then
        # Legacy awk may reject long input lines after printing partial output.
        all=""
        while IFS= read -r line; do
            [[ "; $all; " == *"; $line; "* ]] || all="${all:+$all; }$line"
        done < "$CIIP_COMMAND_LOG"
    fi
    [[ ! -s "$CIIP_COMMAND_LOG.reason" ]] || reason=$(cat -- "$CIIP_COMMAND_LOG.reason")
    [[ "${2:-}" == preview ]] || command_log_clear
    printf '%s' "${all:-실행 없음: $reason}"
}
