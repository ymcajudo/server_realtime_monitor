# 서버 실시간 행위 점검 프로그램 (샘플)

로그인한 사용자가 명령어 입력, 검색(셸 히스토리), 파일 전송, 네트워크 연결로
어떤 일을 하는지 실시간으로 수집해 표로 보여주고, 해킹 관련 패턴을 위험도로 표시합니다.
Linux / Windows 공용, Python 표준 라이브러리만으로 동작합니다 (psutil 있으면 상세 수집).

## 파이썬 가상환경 만들기와 실행 (Windows)

아래 명령은 `server_monitor.py`가 있는 폴더에서 실행하는 기준입니다.
다른 폴더에 있으면 먼저 그 폴더로 이동합니다. (Python 3.9 이상 필요)

```powershell
# server_monitor.py가 있는 폴더로 이동 (이미 그 폴더면 생략)
cd <server_monitor.py가 있는 폴더>

# 1) 가상환경 생성 (최초 1회만)
python -m venv .venv

# 2) 가상환경 활성화 (프로그램을 실행할 때마다)
.venv\Scripts\Activate.ps1

# 3) 패키지 설치 (최초 1회만, psutil)
pip install -r requirements.txt

# 4) 프로그램 실행
python -X utf8 server_monitor.py --once
```

- 활성화가 되면 프롬프트 앞에 `(.venv)`가 붙습니다. 종료할 때는 `deactivate`를 입력합니다.
- 활성화 시 실행 정책 오류가 나면 아래 명령을 먼저 실행한 뒤 다시 활성화합니다.

  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  ```

- cmd(명령 프롬프트)에서는 활성화 대신 `.venv\Scripts\activate.bat`를 실행합니다.
- 활성화 없이 실행하려면 `.venv\Scripts\python.exe -X utf8 server_monitor.py --once`처럼
  가상환경의 python을 직접 지정합니다.

## 실행 (Linux/macOS 포함)

```bash
# Linux/macOS 가상환경 (최초 1회 생성, 실행 시마다 활성화)
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1회 수집 (실서버)
python server_monitor.py --once

# 실시간 갱신 (5초 간격 폴링: 매 갱신마다 재수집, 직전 갱신 이후 새로 발견된 행에 (신규) 표시)
python server_monitor.py --watch 5

# 해킹 탐지 데모 (가상 시나리오)
python server_monitor.py --demo

# HTML 리포트 저장(3초 간격 모니터링)
python server_monitor.py --watch 3 --html report.html
```

설치(선택, 권장): `pip install psutil` — 타 사용자 프로세스/네트워크 연결까지 수집
Windows 콘솔 한글 깨짐 방지: `python -X utf8 server_monitor.py ...`

## 화면 구성

| 구분 | 내용 |
|---|---|
| [1] 접속 사용자 현황 | 사용자, 서버/OS, 터미널, 로그인 시각, 출처(IP/콘솔), 현재 실행 중 프로세스 |
| [2] 실시간 활동 | 시간, 사용자, 유형(명령어/검색·히스토리/파일전송/네트워크), 내용, 위험도, 판정 |
| [3] 해킹 의심 상세 | 위험 행위만 분류(자격증명 탈취, 리버스 셸 등)와 사유로 재표시 |

판정: `CRITICAL [!!] 해킹 의심`(빨강) / `HIGH [!] 주의`(노랑) / `MEDIUM [*] 확인필요`(노랑) / `LOW [OK] 정상`

## 수집 방식

| 항목 | Windows | Linux |
|---|---|---|
| 로그인 사용자 | psutil.users() → 없으면 `quser` | psutil.users() → 없으면 `who` |
| 프로세스/명령줄 | psutil → PowerShell `Win32_Process` | psutil → `ps -eo user,comm,args` |
| 검색·명령 히스토리 | `%APPDATA%\...\PSReadLine\ConsoleHost_history.txt` (실행시각은 PowerShell Operational 4104 로그와 대조, 기록이 있을 때만) | `~/.bash_history`, `~/.zsh_history` (`#epoch` 주석·zsh 확장형 시각 파싱) |
| cmd 대화형 명령 | cmd가 속한 콘솔 버퍼를 읽어 프롬프트 줄(`>명령`) 추출 (유형: 콘솔(cmd)) | - (Linux는 셸 히스토리로 수집) |
| 네트워크 연결 | psutil `net_connections` (ESTABLISHED) | psutil / `ss -tnp` |
| 파일 전송 | curl/wget/scp/Invoke-WebRequest/BITS/certutil 등 명령 패턴 + 프로세스 | 동일 |

## 탐지 규칙 예시 (server_monitor.py RULES)

- CRITICAL: mimikatz/lsass 덤프, 리버스 셸(`bash -i >& /dev/tcp/...`, `powershell -enc`),
  `/etc/shadow`·SAM 조회, sqlmap/hydra/hashcat
- HIGH: nmap 포트 스캔, 섀도우 복사본 삭제(vssadmin), 지속성 등록(crontab/schtasks/레지스트리 Run),
  계정 추가(net user /add, useradd), 민감 파일(id_rsa/.env) 외부 전송(scp)
- MEDIUM: curl/wget/scp 등 외부 전송, zip 비밀번호 압축, sudo su, 로그 삭제

## 실서버 배포 시 주의 (샘플의 한계)

1. **권한**: 타 사용자 히스토리·프로세스는 관리자(root/Administrator) 권한이 필요합니다.
   Linux는 `/etc/systemd/system/server-monitor.service`로 상주 서비스 등록,
   Windows는 작업 스케줄러에 "관리자 권한으로 실행" 등록을 권장합니다.
2. **이벤트 기반 수집으로 고도화 권장**: 현재 샘플은 주기적 폴링 방식입니다.
   실제 운영에서는 Linux auditd(`auditctl -a always,exit -F arch=b64 -S execve`),
   Windows Sysmon(프로세스 생성 이벤트 1번/Sysmon, 보안 이벤트 4688)을 연동하면
   삭제·조작이 불가능한 실시간 로그를 받을 수 있습니다.
3. **실시간 방식의 한계**: `--watch`는 이벤트 통지가 아닌 폴링입니다. 지정 간격마다
   전체를 다시 수집하므로, 간격 사이에 끝나고 사라진 단명 명령/프로세스는 놓칠 수 있습니다.
   히스토리는 **실제 실행시각이 별도 기록에서 확인될 때만** 그 시각을 표시합니다
   (PowerShell 4104 스크립트 블록 로그, bash `#epoch` 주석, zsh 확장형 타임스탬프).
   확인할 수 없는 과거 기록은 수집 시각으로 대체하지 않고 "시각없음"으로 표시합니다.
   PSReadLine 히스토리 파일 자체에는 시각이 없어, 로그 보존기간이 지난 기록이나
   4104에 남지 않은 대화형 명령은 실제 시각을 복구할 수 없습니다
   (이 PC에서 대화형·단순 실행 명령은 4104에 남지 않는 것을 확인했습니다).
   과거 기록이 매 갱신마다 다시 보일 수 있는 점은 아래와 같이 구분합니다.
   첫 갱신은 "(기준 기록)"으로 표시하고,
   이후 갱신에서는 새로 발견된 행에만 `(신규)`를 붙입니다. 진짜 이벤트 기반 실시간 수집은
   아래 2번의 auditd/Sysmon 연동이 필요합니다.
4. 규칙 기반 탐지는 오탐/미탐이 있으므로, 의심 건은 원본 로그와 대조하는 절차가 필요합니다.
5. **cmd 내장 명령 수집 방식**: `dir`, `cd`, `type` 등은 cmd.exe 내부에서 처리되어
   히스토리 파일도 프로세스 생성 이벤트도 남지 않습니다. 그래서 이 프로그램은 cmd 콘솔
   버퍼를 직접 읽어 프롬프트 줄의 명령을 추출합니다. 명령 줄이 화면 위로 스크롤되어
   사라지면 명령 텍스트는 복구할 수 없어, `dir` 출력 헤더("디렉터리"/"개 파일") 패턴으로
   "dir 실행 추정"으로 표시합니다. Windows Terminal에서도 동작하며, 같은 사용자 세션의
   콘솔만 읽을 수 있습니다. (관리자 권한의 보안 이벤트 4688/Sysmon은 대화형 내장 명령이
   아닌 외부 프로세스 실행만 잡으므로 이 용도에는 부적합합니다.)
