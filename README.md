# KISA CIIP 2026 인프라 보안 점검 스크립트

2026년 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 가이드에 따라 서버, PC, 웹 서비스, DBMS의 설정을 점검합니다. 대상 호스트에서 Bash 또는 PowerShell로 실행하면 항목별 판정과 그 근거를 JSON·텍스트 보고서로 확인할 수 있습니다.

## 빠른 시작

점검할 호스트에서 저장소를 내려받습니다.

```sh
git clone https://github.com/rebugui/KISA-CIIP-2026.git
cd KISA-CIIP-2026
```

**Debian 서버**에서 한 항목을 먼저 확인하려면 아래 첫 번째 명령을 실행하세요. 두 번째 명령은 같은 서버의 Unix 항목 67개를 점검합니다.

```bash
bash 01.Unix서버/Debian/U01_check.sh
bash 01.Unix서버/Debian/01.Unix서버_Debian_run_all.sh
```

**Windows PC**에서는 저장소 루트에서 PowerShell을 열고 PC 전용 실행기를 사용하세요.

```powershell
.\07.PC\07.PC_run_all.ps1
```

스크립트는 저장소의 공통 모듈을 사용하므로 폴더 구조를 유지하세요. 웹 서비스와 DBMS는 대상 인스턴스의 설정 경로, 조회 계정 또는 승인 목록이 필요할 수 있습니다. JEUS·WebtoB·Altibase·Tibero·CUBRID 일괄 실행에는 Python 3이 필요합니다.

## 점검 대상

아래 숫자는 플랫폼별로 제공하는 점검 항목 수입니다. 같은 가이드 항목을 여러 플랫폼에서 구현한 경우 각각 집계해 총 728개 스크립트를 제공합니다.

| 분류 | 플랫폼별 항목 수 | 실행 환경 |
| --- | --- | --- |
| [Unix 서버](01.Unix서버/) | Debian, RedHat, AIX, HP-UX, Solaris 각 67개 | Bash |
| [Windows Server](02.Windows서버/) · [Windows PC](07.PC/) | 서버 64개, PC 18개 | PowerShell |
| [웹 서비스](03.웹서버/) | Apache, Nginx, Tomcat, IIS 각 26개 · JEUS 18개 · WebtoB 20개 | IIS는 PowerShell, 나머지는 Bash |
| [DBMS](08.DBMS/) | MySQL, PostgreSQL, Oracle 각 26개 · MSSQL 실행 환경별 26개 · Altibase 16개 · Tibero 16개 · CUBRID 7개 | Bash, MSSQL은 PowerShell도 제공 |

검증 범위는 제품과 버전에 따라 다릅니다. CUBRID는 11.4.7의 실행 중인 DB에서 계정 증적 수집과 일괄 점검을 확인했습니다. JEUS·WebtoB는 설정 사본과 응답 증적으로 검사했고, 두 제품의 실제 엔진 기동 시험과 Tibero의 실행 중 카탈로그 검증은 남아 있습니다.

## 결과 읽기

실행한 플랫폼 폴더의 `results/YYYYMMDD/`에서 보고서를 확인하세요. JSON의 `item_id`로 가이드 항목을 찾고, `final_result`와 `inspection.summary`를 함께 읽으세요.

| 판정 | 확인할 내용 |
| --- | --- |
| `GOOD` · 양호 | 수집된 증적이 해당 항목의 양호 기준을 충족합니다. |
| `VULNERABLE` · 취약 | 보고서의 근거와 대상 설정을 대조한 뒤 조치합니다. |
| `MANUAL` · 수동진단 | 필요한 권한, 유효 설정 또는 기관 승인 기록을 확인해 판정을 마무리합니다. |
| `N/A` · 해당 없음 | 대상 환경이 항목의 적용 범위에서 제외되는 사유를 확인합니다. |

일괄 실행 오류가 있으면 해당 항목의 결과를 다시 확인하세요. 결과 파일에는 호스트명, 계정명, 경로 등 내부 정보가 포함될 수 있습니다.

## 제품별 실행 안내

- [Unix 권한·시각·로그 점검](docs/unix.md)
- [웹 서비스 설정과 HTTP 응답 증적](docs/web.md)
- [DBMS 연결·승인 목록·SQL 증적](docs/dbms.md)
- [CUBRID 계정 증적 수집](08.DBMS/CUBRID/README.md)

[라이선스](LICENSE) · [오류 및 오탐 제보](https://github.com/rebugui/KISA-CIIP-2026/issues)
