#!/bin/bash
# Inspect hidden entries in local login-account homes.

audit_linux_hidden_home_entries() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="로컬 로그인 계정 홈의 숨김 항목을 모두 확인할 수 없습니다."
    command_result=""
    command_executed="로컬 로그인 계정 홈에서 find -xdev로 숨김 파일과 디렉터리 수집"
    local uid_min uid home shell output searched=0 files=0 directories=0 links=0 errors=0
    local -A seen_homes=()
    uid_min="$(awk '$1 == "UID_MIN" && $2 ~ /^[0-9]+$/ { value=$2 } END { print value }' /etc/login.defs 2>/dev/null || true)"
    uid_min="${uid_min:-1000}"

    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r _ _ uid _ _ home shell; do
            case "${shell##*/}" in false|nologin|null) continue ;; esac
            if [[ ! "$uid" =~ ^[0-9]+$ ]]; then
                errors=$((errors + 1))
                continue
            fi
            if (( 10#$uid != 0 && 10#$uid < 10#$uid_min )); then
                continue
            fi
            if [[ "$home" != /* || "$home" == / || ! -d "$home" ]]; then
                errors=$((errors + 1))
                continue
            fi
            [[ -z "${seen_homes[$home]+set}" ]] || continue
            seen_homes["$home"]=1
            searched=$((searched + 1))
            if ! output="$(set -o pipefail
                find -H "$home" -xdev -mindepth 1 -name '.*' \( -type f -o -type d -o -type l \) -printf '%y\n' 2>/dev/null |
                    awk '
                        $0 == "f" { files++ }
                        $0 == "d" { directories++ }
                        $0 == "l" { links++ }
                        END { printf "%d:%d:%d", files, directories, links }
                    '
            )"; then
                errors=$((errors + 1))
            fi
            if [[ "$output" =~ ^([0-9]+):([0-9]+):([0-9]+)$ ]]; then
                files=$((files + 10#${BASH_REMATCH[1]}))
                directories=$((directories + 10#${BASH_REMATCH[2]}))
                links=$((links + 10#${BASH_REMATCH[3]}))
            else
                errors=$((errors + 1))
            fi
        done </etc/passwd
        command_result="검색한 로그인 계정 홈 ${searched}개, 숨김 파일 ${files}개, 디렉터리 ${directories}개, 링크 ${links}개, 확인 불가 또는 검색 오류 ${errors}건"
        if (( searched > 0 && files + directories + links == 0 && errors == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="검색한 로컬 홈에서 숨김 파일·디렉터리·링크를 찾지 못했습니다."
        elif (( files + directories + links > 0 )); then
            inspection_summary="발견한 숨김 항목을 기관의 승인 목록 및 설치 내역과 대조하세요."
        fi
    fi
}
