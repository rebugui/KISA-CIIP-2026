#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_service_evidence.sh"

audit_unix_automount() {
    local platform="$1" nfsconf="$2" mount_table="$3"
    shift 3
    local state result map active=0 configured=0 unknown=0
    command_executed="자동 마운트 프로세스, 제품별 서비스 상태 및 마스터 맵 조회"
    if result=$(count_unix_daemons 'automount|automountd|amd') && [[ "$result" =~ ^[0-9]+$ ]]; then
        active="$result"
    else
        unknown=$((unknown + 1))
    fi

    case "$platform" in
        AIX)
            if state=$(LC_ALL=C lssrc -s automountd 2>/dev/null | awk '
                $1 == "automountd" && $NF == "active" { active=1 }
                $1 == "automountd" && $NF == "inoperative" { inactive=1 }
                END { if (active) print "active"; else if (inactive) print "inactive" }
            '); then
                case "$state" in
                    active) active=$((active + 1)) ;;
                    inactive) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        HP-UX)
            if state=$(read_unix_startup_switch "$nfsconf" AUTOMOUNT); then
                case "$state" in
                    enabled) configured=$((configured + 1)) ;;
                    disabled) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
        Solaris)
            if state=$(LC_ALL=C svcs -H -o state svc:/system/filesystem/autofs:default 2>/dev/null); then
                case "$state" in
                    online|degraded) active=$((active + 1)) ;;
                    disabled) ;;
                    offline|maintenance) configured=$((configured + 1)) ;;
                    *) unknown=$((unknown + 1)) ;;
                esac
            else
                unknown=$((unknown + 1))
            fi
            ;;
    esac

    if [[ -e "$mount_table" || -L "$mount_table" ]]; then
        if [[ -f "$mount_table" ]] &&
           result=$(awk -v platform="$platform" '
               { sub(/#.*/, "") }
               platform == "AIX" && /^[[:space:]]*vfs[[:space:]]*=[[:space:]]*autofs[[:space:]]*$/ { n++ }
               platform == "HP-UX" && $3 == "autofs" { n++ }
               platform == "Solaris" && $4 == "autofs" { n++ }
               END { print n+0 }
           ' "$mount_table" 2>/dev/null) && [[ "$result" =~ ^[0-9]+$ ]]; then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    fi

    for map in "$@"; do
        [[ -e "$map" || -L "$map" ]] || continue
        if [[ -f "$map" ]] &&
           result=$(awk '!/^[[:space:]]*([#]|$)/ { n++ } END { print n+0 }' "$map" 2>/dev/null) &&
           [[ "$result" =~ ^[0-9]+$ ]]; then
            configured=$((configured + result))
        else
            unknown=$((unknown + 1))
        fi
    done

    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="자동 마운트 설정과 실제 서비스 상태를 대조하세요."
    command_result="실행 근거 ${active}건, 설정 근거 ${configured}건, 확인 불가 ${unknown}건"
    if (( active > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="자동 마운트 데몬이 실행 중입니다."
    elif (( configured == 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 범위에서 자동 마운트 데몬 실행이나 마스터 맵 설정을 찾지 못했습니다."
    fi
}
