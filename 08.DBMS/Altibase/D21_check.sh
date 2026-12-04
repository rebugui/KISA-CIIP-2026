#!/bin/bash
# KISA CIIP 2026 | Altibase | D-21 | 객체 권한 재부여 제한
# 전체 카탈로그에서 grant_option_inventory.sql을 실행한 결과를 사용합니다.
# 승인 관리자 파일에 계정명을 한 줄에 하나씩 지정합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_account_inventory.sh"

ITEM_ID="D-21"
ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

diagnose_dbms_account_inventory "${CIIP_ALTIBASE_GRANT_OPTION_EVIDENCE:-}" \
    "${CIIP_ALTIBASE_GRANT_OPTION_APPROVED_ADMINS:-}" "" 1
