#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-07 | 기본 샘플 및 매뉴얼 파일 확인

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/web_default_content.sh"
source "${LIB_DIR}/webtob_install_home.sh"

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

home="$(webtob_install_home)" || home=""
marker=wscfl
if [[ -n "$home" && -n "${WEBTOB_HOME:-${WEBTOB6_HOME_PATH:-}}" ]]; then
    marker=wsadmin
    if [[ -x "$home/bin/webtob" ]]; then marker=webtob; fi
fi
diagnose_web_default_content "$home" "$marker" bin/wsboot docs/manuals samples
