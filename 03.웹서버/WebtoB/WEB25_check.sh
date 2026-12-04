#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-25 | 보안 패치 관리

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/web_patch_evidence.sh"
source "${LIB_DIR}/webtob_install_home.sh"

ITEM_ID="WEB-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
GUIDELINE_PURPOSE="주기적인 최신 보안 패치를 통해 보안성 및 시스템 안정성을 확보하기 위함"
GUIDELINE_THREAT="주기적으로 최신 보안 패치를 적용하지 않을 경우, 알려진 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="최신 보안 패치가 적용되어 있으며, 패치 적용 정책을 수립하여 주기적인 패치 관리를 하는 경우"
GUIDELINE_CRITERIA_BAD="최신 보안 패치가 적용되어 있지 않거나 패치 적용 정책을 수립 및 주기적인 패치 관리를 하지 않는 경우"
GUIDELINE_REMEDIATION="패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수립 및 적용하도록 설정"

home="$(webtob_install_home)" || home=""
if [[ -n "$home" && -n "${WEBTOB_HOME:-${WEBTOB6_HOME_PATH:-}}" ]]; then
    if [[ -x "$home/bin/wsadmin" ]]; then
        diagnose_web_patch_evidence WebtoB "$home" wsadmin --version
    else
        diagnose_web_patch_evidence WebtoB "$home" webtob -v
    fi
else
    diagnose_web_patch_evidence WebtoB "$home" wscfl -v
fi
