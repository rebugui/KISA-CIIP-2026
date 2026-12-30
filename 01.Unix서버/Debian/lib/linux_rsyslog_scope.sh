#!/bin/bash
# Current files reachable from verified literal rsyslog launch roots, not loaded memory.
# results.sh가 없으면 기록하지 않는다.
declare -F command_read >/dev/null || command_read() { :; }
declare -F command_processes >/dev/null || command_processes() { :; }
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)
declare -F command_value >/dev/null || command_value() { command_exec "$@"; }

ciip_rsyslog_collect() {
    # 단일 경로의 메타데이터만 짧은 텍스트다. 목록과 NUL 구분 출력은 파일로 기록한다.
    if [[ "$1" == stat || ( "$1" == env && "${3:-}" == ls && "${4:-}" == -ldL ) ]]; then
        command_value "$@"
    else
        command_exec "$@"
    fi
}

ciip_rsyslog_note_unknown() {
    ciip_rsyslog_unknown=true
    ciip_rsyslog_evidence+="- 확인하지 못한 범위: $1"$'\n'
}

# 포함 파일은 판정하지 않으므로 확인하지 못해도 보고서에만 적는다.
ciip_rsyslog_note_include() {
    ciip_rsyslog_evidence+="- 확인하지 못한 포함 범위(판정 제외): $1"$'\n'
}

ciip_rsyslog_walk() {
    local file="$1" depth="$2" identity size previous edges kind mode pattern parent candidate metadata listing glob_status parent_uid parent_mode parent_name
    local -a matches=()
    local note=ciip_rsyslog_note_unknown
    (( depth == 0 )) || note=ciip_rsyslog_note_include
    if (( depth > 16 || ciip_rsyslog_count >= 128 || ciip_rsyslog_edge_count >= 256 )); then
        ciip_rsyslog_note_include '포함 깊이/파일 수 상한 도달'; return 0
    fi
    if [[ ! -f "$file" ]] || ! identity=$(ciip_rsyslog_collect stat -Lc '%d:%i' -- "$file" 2>/dev/null); then
        "$note" "$file: 파일·메타데이터·읽기 확인 불가"; return 0
    fi
    case "$ciip_rsyslog_stack" in *"|$identity|"*) ciip_rsyslog_note_include "$file: 포함 순환"; return 0;; esac
    case "$ciip_rsyslog_seen" in *"|$identity|"*)
        case "$ciip_rsyslog_seen_paths" in *$'\n'"$file"$'\n'*) return 0;;
            *) ciip_rsyslog_note_include "$file: 동일 inode의 다른 경로·부모 권한 추가 확인";return 0;; esac ;;
    esac
    ciip_rsyslog_seen+="|$identity|";ciip_rsyslog_seen_paths+="$file"$'\n'
    previous=$ciip_rsyslog_stack;ciip_rsyslog_stack+="|$identity|"
    ciip_rsyslog_count=$((ciip_rsyslog_count+1));
    (( depth == 0 )) || ciip_rsyslog_includes+=("$file")
    if [[ ! -r "$file" ]];then ciip_rsyslog_note_include "$file: 내용 읽기 확인 불가";ciip_rsyslog_stack=$previous;return 0;fi
    [[ ! -L "$file" ]] || "$note" "$file: 심볼릭 링크 대상의 별도 부모 범위 확인 필요"
    parent=${file%/*}
    while [[ -n "$parent" ]]; do
        [[ ! -L "$parent" ]] || "$note" "$parent: 심볼릭 링크 경로의 실제 부모 범위 확인 필요"
        if ! metadata=$(ciip_rsyslog_collect stat -Lc '%u:%a:%U' -- "$parent" 2>/dev/null) || [[ ! "$metadata" =~ ^([0-9]+):([0-7]{1,4}):([^:]+)$ ]]; then
            "$note" "$parent: 부모 메타데이터 확인 불가";break
        fi
        parent_uid=${BASH_REMATCH[1]};parent_mode=${BASH_REMATCH[2]};parent_name=${BASH_REMATCH[3]}
        if [[ "$parent_uid" != 0 && "$parent_name" != bin && "$parent_name" != sys ]] || (( (8#$parent_mode & 0022) != 0 )); then
            "$note" "$parent: 부모 디렉터리 쓰기·sticky·ACL 범위 추가 확인"
        fi
        if ! listing=$(ciip_rsyslog_collect env LC_ALL=C ls -ldL -- "$parent" 2>/dev/null) || [[ "${listing:10:1}" != ' ' && "${listing:10:1}" != '.' ]]; then
            "$note" "$parent: 부모 유효 권한 추가 확인"
        fi
        [[ "$parent" != / ]] || break
        parent=${parent%/*};[[ -n "$parent" ]] || parent=/
    done
    if ! size=$(ciip_rsyslog_collect stat -Lc '%s' -- "$file" 2>/dev/null) || [[ ! "$size" =~ ^[0-9]+$ ]] || ((size>1048576));then
        ciip_rsyslog_note_include "$file: 내용 크기 조회 실패/1MiB 상한 초과"
        ciip_rsyslog_stack=$previous;return 0
    fi
    if ! edges=$(ciip_rsyslog_collect awk -f "$ciip_rsyslog_parser" "$file" 2>/dev/null); then
        ciip_rsyslog_note_include "$file: 포함 내용 조회 실패"
    else
        while IFS=$'\t' read -r kind mode pattern; do
            [[ -n "$kind" ]] || continue
            if ((ciip_rsyslog_edge_count>=256));then
                ciip_rsyslog_note_include '포함 경로 수 상한 도달';break
            fi
            ciip_rsyslog_edge_count=$((ciip_rsyslog_edge_count+1))
            if [[ "$kind" != I ]]; then ciip_rsyslog_note_include "$file: $mode";continue;fi
            parent=${pattern%/*};[[ -n "$parent" ]] || parent=/
            if [[ "$mode" == legacy && "$pattern" == */ ]]; then parent=${pattern%/};pattern+='*';fi
            # Only basename globs are supported. Never execute shell expansion expressions.
            if [[ "$parent" == *'*'* || "$parent" == *'?'* || "$parent" == *'['* || ! -d "$parent" || ! -r "$parent" || ! -x "$parent" ]] ||
                ! ciip_rsyslog_collect ls -A -- "$parent" >/dev/null 2>&1; then
                ciip_rsyslog_note_include "$pattern: 부모 목록/복합 glob 확인 불가";continue
            fi
            matches=();glob_status=missing
            while IFS= read -r -d '' candidate;do
                case "$candidate" in
                    __CIIP_GLOB_STATUS_*) glob_status=${candidate#__CIIP_GLOB_STATUS_} ;;
                    *) matches+=("$candidate") ;;
                esac
            done < <(
                if ciip_rsyslog_collect bash -c 'ulimit -v 131072 2>/dev/null || exit 125; shopt -s nullglob; IFS=; values=( $1 ); if [[ -n "${values[0]:-}" ]] && (( ${#values[@]} > 128 ));then exit 125;fi; if [[ -n "${values[0]:-}" ]];then printf "%s\0" "${values[@]}";fi' rsyslog-glob "$pattern";then
                    printf '__CIIP_GLOB_STATUS_0\0'
                else printf '__CIIP_GLOB_STATUS_%s\0' "$?";fi
            )
            if [[ "$glob_status" != 0 ]];then
                ciip_rsyslog_note_include "$pattern: glob 조회 실패";continue
            fi
            if [[ -z "${matches[0]:-}" ]]; then
                ciip_rsyslog_evidence+="- 포함 경로 $pattern: 일치하는 파일 없음 ($mode)"$'\n'
                # 폴더를 읽었고 와일드카드 결과만 없으면 $IncludeConfig도 오류가 아니다. 이름을 지정한 파일은 여기로 오지 않는다.
                [[ "$mode" == optional || "$mode" == legacy ]] || ciip_rsyslog_note_include "$pattern: 필수 포함 누락 의미 확인 필요"
                continue
            fi
            for candidate in "${matches[@]}"; do
                if [[ "$candidate" == *$'\n'* || "$candidate" == *$'\t'* || -d "$candidate" ]]; then
                    ciip_rsyslog_note_include "$pattern: 제어문자 경로/포함 디렉터리 범위 확인 필요";continue
                fi
                ciip_rsyslog_walk "$candidate" "$((depth+1))"
            done
        done <<< "$edges"
    fi
    ciip_rsyslog_stack=$previous
}

ciip_linux_rsyslog_scope() {
    local default_config="$1" proc_root="${2:-/proc}" binary path name state arg config i token valid edges config_seen found=false
    local -a argv=()
    ciip_rsyslog_unknown=false;ciip_rsyslog_evidence='';ciip_rsyslog_files=();ciip_rsyslog_includes=()
    ciip_rsyslog_seen='';ciip_rsyslog_seen_paths=$'\n';ciip_rsyslog_stack='';ciip_rsyslog_count=0;ciip_rsyslog_edge_count=0
    ciip_rsyslog_parser="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/rsyslog_literal_includes.awk"
    binary=$(type -P rsyslogd) || binary=''
    if [[ ! -r "$proc_root/self/comm" || $EUID != 0 ]]; then
        ciip_rsyslog_note_unknown '프로세스 가시성/비root 실행 설정 범위 미확인'
    fi
    command_processes "$proc_root"
    for path in "$proc_root"/[0-9]*/comm; do
        if ! { IFS= read -r name < "$path"; } 2>/dev/null; then
            [[ ! -d "${path%/comm}" ]] || ciip_rsyslog_note_unknown '프로세스 이름 조회 실패'
            continue
        fi
        case "$name" in syslog-ng|syslogd) ciip_rsyslog_note_unknown '다른 로깅 제품의 설정 범위 확인 필요';continue;; rsyslogd) ;; *) continue;; esac
        path=${path%/comm}
        if ! state=$(ciip_rsyslog_collect awk '$1=="State:" {print $2}' "$path/status" 2>/dev/null) || [[ -z "$state" ]]; then
            ciip_rsyslog_note_unknown "$path: 프로세스 상태 조회 실패";continue
        fi
        [[ "$state" != Z && "$state" != X ]] || continue
        found=true
        if [[ "$binary" != /* || ! "$path/exe" -ef "$binary" || ! -r "$path/cmdline" ]]; then
            ciip_rsyslog_note_unknown "$path: 실행 파일·원래 인수 확인 불가";continue
        fi
        command_read -0 "$path/cmdline"
        argv=();arg=''
        if ! { while IFS= read -r -d '' arg; do argv+=("$arg");done < "$path/cmdline"; } 2>/dev/null || [[ -n "$arg" ]]; then
            ciip_rsyslog_note_unknown "$path: 실행 인수 읽기/마지막 NUL 확인 불가";continue
        fi
        if [[ "${argv[0]:-}" != "$binary" && "${argv[0]:-}" != rsyslogd ]]; then
            ciip_rsyslog_note_unknown "$path: 재작성 또는 미식별 실행 인수";continue
        fi
        config=$default_config;valid=true;config_seen=false
        for ((i=1;i<${#argv[@]};i++));do
            token=${argv[i]}
            case "$token" in
                -n|-d|-4|-6|-x|-i?*) ;; # -i 값은 PID 파일 경로다.
                -f|-i) i=$((i+1));if ((i>=${#argv[@]}));then valid=false;break;fi
                    if [[ "$token" == -f ]];then
                        if [[ "$config_seen" == true && "$config" != "${argv[i]}" ]];then valid=false;fi
                        config=${argv[i]};config_seen=true
                    fi ;;
                -f?*) if [[ "$config_seen" == true && "$config" != "${token#-f}" ]];then valid=false;fi;config=${token#-f};config_seen=true ;;
                *) valid=false ;;
            esac
        done
        if [[ "$valid" != true || "$config" != /* || "$config" == *$'\n'* || "$config" == *$'\t'* ]];then
            ciip_rsyslog_note_unknown "$path: 설정 경로·옵션 범위 미확인";continue
        fi
        ciip_rsyslog_evidence+="- rsyslogd PID ${path##*/} 설정 파일: $config (현재 파일 기준, 로드 시점 별도 확인)"$'\n'
        # 다른 프로세스의 포함 파일이어도 이 프로세스의 주 설정 파일이면 판정한다. 범위도 프로세스마다 따로 확인한다.
        for path in ${ciip_rsyslog_files[@]+"${ciip_rsyslog_files[@]}"}; do
            [[ "$path" != "$config" ]] || continue 2
        done
        ciip_rsyslog_files+=("$config")
        ciip_rsyslog_seen='';ciip_rsyslog_seen_paths=$'\n';ciip_rsyslog_stack='';ciip_rsyslog_count=0;ciip_rsyslog_edge_count=0
        ciip_rsyslog_walk "$config" 0
    done
    # 주 설정 파일이나 이미 적은 포함 파일은 참고 목록에서 뺀다.
    local listed=$'\n'
    local -a includes=(${ciip_rsyslog_includes[@]+"${ciip_rsyslog_includes[@]}"})
    for path in "$default_config" /etc/syslog.conf ${ciip_rsyslog_files[@]+"${ciip_rsyslog_files[@]}"}; do listed+="$path"$'\n'; done
    ciip_rsyslog_includes=()
    for path in ${includes[@]+"${includes[@]}"}; do
        [[ "$listed" != *$'\n'"$path"$'\n'* ]] || continue
        listed+="$path"$'\n'
        ciip_rsyslog_includes+=("$path")
    done
    if [[ "$found" == false && -f "$default_config" ]];then
        if ! edges=$(ciip_rsyslog_collect awk -f "$ciip_rsyslog_parser" "$default_config" 2>/dev/null) || [[ -n "$edges" ]];then
            ciip_rsyslog_note_include '기본 파일의 포함 설정과 실제 rsyslog 사용 범위 연결 미확인'
        fi
    fi
}
