#!/bin/bash
# KISA CIIP 2026 | Altibase | D-17 | 감사 저장소 접근 검토
# 실제 감사 로그 저장 경로 또는 syslog 대상을 확인하고 파일·디렉터리 ACL,
# 소유권 및 그룹 멤버십을 검토하여 유효 접근 주체를 수집합니다.
# 검토 범위에 DB 감사 저장 객체가 있으면 소유권과 직접·간접 권한도 포함합니다.
# 증적 형식은 CIIP:D17:COUNT:<행 수>:END 및 CIIP:D17:ACCOUNT:<주체>:END입니다.
# 접근 주체를 중복 제거하고, 별도 승인 파일에는 같은 이름 체계를 사용합니다.
# 전체 접근 범위를 확인한 경우에만 증적을 입력합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_account_inventory.sh"

ITEM_ID="D-17"
ITEM_NAME="AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

diagnose_dbms_account_inventory "${CIIP_ALTIBASE_AUDIT_ACCESS_EVIDENCE:-}" \
    "${CIIP_ALTIBASE_AUDIT_APPROVED_ADMINS:-}"
