#!/bin/bash
# KISA CIIP 2026 | Altibase | D-26 | 감사 기록 정책
# audit_policy_inventory.sql의 CIIP 상태 행을 사용합니다.
# 감사 대상, 실제 기록 생성, 저장 및 보존을 승인된 기관 정책과 대조합니다.
# 전체 적용은 MATCH, 미수립·미적용은 GAP, 증적 부족은 UNKNOWN으로 표기합니다.
# 검토 결과를 CIIP:D26:POLICY:<결과>:END 형식으로 상태 행에 추가합니다.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

source "${LIB_DIR}/dbms_audit_policy.sh"

ITEM_ID="D-26"
ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

diagnose_dbms_audit_policy "${CIIP_ALTIBASE_AUDIT_POLICY_EVIDENCE:-}"
