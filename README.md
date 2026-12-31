# 말랑말랑 방화벽

접속이 안 되는 포트를 무엇이 막는지 찾고, macOS와 Windows의 방화벽을 한 화면에서 보고 관리하는 앱

**[소개 페이지](https://hossam.kr/apps/mallang-firewall/) · [사용법](https://hossam.kr/apps/mallang-firewall/manual.html) · [내려받기](https://github.com/leekh4232/mallang-firewall/releases/latest)**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/find-dark.webp">
  <img src="docs/assets/find.webp" alt="원인 찾기 화면. 8080번을 검사해 앱 방화벽이 예시서버.app을 막고 있다는 결론과 허용 단추가 보임">
</picture>

그림은 앱의 화면 코드에 예시 값을 넣어 그린 것이며 실제 컴퓨터의 정보가 아님

> [!WARNING]
> 방화벽을 실제로 바꾸는 앱임. 원격으로 접속한 채 그 접속에 쓰는 포트나 앱을 막으면 연결이 끊기고 다시 들어오지 못할 수 있음. 바꾸기 전에 원격 접속에 쓰는 포트와 앱을 [보호 목록](#보호-목록)에 먼저 등록해야 함

확인하지 못한 동작이 있음. [확인 범위](#확인-범위) 참고

## 기능

- 접속이 안 되는 포트의 원인 찾기: 프로그램, 포트 규칙, 앱 방화벽 순서로 검사
- 방화벽 상태와 연결을 기다리는 포트 요약
- 포트 열기·닫기: 재부팅까지나 계속 중 선택
- 앱 허용·차단
- 방화벽 켜기·끄기, 모두 차단·은신 모드(맥)
- 변경 기록과 한 건씩 되돌리기
- 원격 접속 포트와 앱의 보호 목록
- 불편한 점 보내기: 화면에서 쓴 글을 이 저장소의 공개 이슈로 등록
- AI와 스크립트가 쓰는 [명령](#명령): 한 가지 일을 하고 JSON을 내는 `mallang-firewall`

## 내려받기

### Homebrew로 설치

맥에서 권장하는 방법임. [Homebrew](https://brew.sh/)가 없으면 터미널에서 아래 명령으로 먼저 설치하고, 끝에 나오는 「Next steps」의 명령까지 실행함

```sh
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
```

이어서 앱을 설치함. 서명이 없는 앱이라 처음 열기 전에 둘째 명령을 한 번 실행함. 이 명령은 macOS의 확인 절차를 건너뛰므로 이 방법으로 받은 앱에만 써야 함

```sh
brew install --cask leekh4232/tap/mallang-firewall
xattr -dr com.apple.quarantine "/Applications/말랑말랑 방화벽.app"
```

직접 받은 앱(`말랑말랑 방화벽.app`이나 `Hossam Firewall.app`)이 「응용 프로그램」 폴더에 있으면 앱을 끝내고 휴지통으로 옮긴 뒤 설치함. 설정은 남음

### Scoop으로 설치

윈도우에서 권장하는 방법임. [Scoop](https://scoop.sh/)이 없으면 PowerShell을 관리자 권한이 아닌 보통 창으로 열어 먼저 설치함. 첫 줄은 내 계정에서 설치 스크립트를 실행할 수 있게 하는 설정이며, 물으면 `Y`를 입력함

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
Invoke-RestMethod -Uri https://get.scoop.sh | Invoke-Expression
```

이어서 앱 목록을 추가하고 앱을 설치함. 목록을 받을 때 Git이 필요하며, 이미 있으면 첫 줄은 건너뜀. 설치한 앱은 시작 메뉴의 「Scoop Apps」에서 엶

```powershell
scoop install git
scoop bucket add hossam https://github.com/leekh4232/scoop-bucket
scoop install hossam/mallang-firewall
```

직접 받은 앱을 쓰고 있었다면 앱을 끝내고 Scoop으로 설치한 뒤 이전 파일을 지움. 설정은 그대로 이어짐

### 업데이트와 삭제

- 맥 업데이트: 앱을 끝낸 뒤 `brew update`, `brew upgrade --cask mallang-firewall` 실행. 맥이 다시 막으면 `xattr` 명령 재실행
- 믿을 수 없는 저장소라는 안내가 나올 때: 앱은 `brew trust --cask leekh4232/tap/mallang-firewall`, 명령은 `brew trust --cask leekh4232/tap/mallang-firewall-cli`를 실행하고 다시 하기
- 맥 삭제: `brew uninstall --cask mallang-firewall`
- 윈도우 업데이트: 앱을 완전히 끝낸 뒤 `scoop update`, `scoop update mallang-firewall` 실행
- 윈도우에서 `scoop list`에 `hossam-firewall`이나 `hossam-firewall-cli`가 보일 때: `scoop update` 뒤에 그 이름으로 업데이트. 설정과 변경 기록은 유지
- 윈도우 삭제: `scoop uninstall mallang-firewall`

지우기 전에 앱의 변경 기록에서 남겨 둘 까닭이 없는 변경을 되돌리고 앱을 끝냄. 앱을 지워도 아래는 그대로 남음

- 이 앱으로 닫거나 연 포트, 허용하거나 차단한 앱, 켜고 끈 방화벽 설정
- 맥에서 「계속」으로 닫은 포트를 부팅할 때마다 다시 닫는 작업(`/Library/LaunchDaemons/hossam-firewall.keep.plist`)
- 윈도우에서 「재부팅까지」 넣은 규칙을 지우는 예약 작업(다음 부팅 때 스스로 없어짐)
- 보호 목록과 변경 기록

### 명령 설치

`mallang-firewall` 명령은 화면 앱과 따로 설치함. 맥에서는 설치한 뒤와 새 버전으로 올린 뒤에 둘째 명령을 한 번씩 실행함

```sh
brew install --cask leekh4232/tap/mallang-firewall-cli
xattr -d com.apple.quarantine "$(brew --prefix)/bin/mallang-firewall"
```

윈도우에서는 위의 방법으로 Scoop과 앱 목록을 준비한 뒤 실행함

```powershell
scoop install hossam/mallang-firewall-cli
```

### 직접 내려받기

| 화면 앱 | 파일 |
|:--|:--|
| 맥 Apple Silicon | [`mallang-firewall-macos-arm64.zip`](https://github.com/leekh4232/mallang-firewall/releases/latest/download/mallang-firewall-macos-arm64.zip) |
| 윈도우 64비트 | [`mallang-firewall-windows-x64.zip`](https://github.com/leekh4232/mallang-firewall/releases/latest/download/mallang-firewall-windows-x64.zip) |

| 명령 | 파일 |
|:--|:--|
| 맥 Apple Silicon | [`mallang-firewall-cli-macos-arm64.zip`](https://github.com/leekh4232/mallang-firewall/releases/latest/download/mallang-firewall-cli-macos-arm64.zip) |
| 윈도우 64비트 | [`mallang-firewall-cli-windows-x64.zip`](https://github.com/leekh4232/mallang-firewall/releases/latest/download/mallang-firewall-cli-windows-x64.zip) |

받은 파일의 SHA-256 값은 [`SHA256SUMS.txt`](https://github.com/leekh4232/mallang-firewall/releases/latest/download/SHA256SUMS.txt)와 견줄 수 있음. 맥은 `shasum -a 256 <파일>`, 윈도우 PowerShell은 `Get-FileHash <파일>`로 구함

### 최소 요구

- 맥: macOS 13 이상, Apple Silicon. Intel 맥은 지원하지 않음
- 윈도우: Windows 10 이상 64비트, 화면 앱은 [WebView2 런타임](https://developer.microsoft.com/microsoft-edge/webview2/) 필요. Windows 11에는 들어 있음

### 서명하지 않은 앱 열기

서명과 공증이 없어 내려받은 앱을 운영체제가 막을 수 있음. 아래 방법은 그 보호를 건너뛰므로 이 저장소의 릴리스에서 받은 파일에만 써야 함

맥은 압축을 풀고 `말랑말랑 방화벽.app`을 응용 프로그램 폴더로 옮긴 뒤 터미널에서 한 번 실행함

```sh
xattr -d -r com.apple.quarantine "/Applications/말랑말랑 방화벽.app"
```

맥에서 명령을 받았으면 압축을 푼 폴더에서 `xattr -d com.apple.quarantine mallang-firewall`을 실행함

윈도우는 압축을 풀고 `mallang-firewall-gui.exe`를 실행함. 「Windows의 PC 보호」 창이 뜨면 「추가 정보」, 「실행」 순서로 고름

## 화면

왼쪽 메뉴에서 상태, 원인 찾기, 포트, 앱, 방화벽, 변경 기록, 보호 목록을 고름

- 값을 읽는 때: 켤 때, 창으로 돌아올 때, 새로 고침을 누를 때
- 맥의 포트 규칙(pf): 「포트 규칙 읽기」를 누르고 관리자 인증을 받은 뒤에만 표시, 그 전에는 「확인 안 함」
- 바꿀 때마다 관리자 인증 한 번(맥은 macOS 인증 창, 윈도우는 사용자 계정 컨트롤)
- 밝은 모양과 어두운 모양: 시스템 설정과 같은 모양
- 창을 닫으면 앱도 종료, 트레이와 상주 기능 없음

### 도움말

누르면 [그림으로 따라 하는 사용법](https://hossam.kr/apps/mallang-firewall/manual.html)이 기본 브라우저에서 열림

- 맥: 화면 맨 위 메뉴 막대의 「도움말」, 「사용법」 또는 앱 왼쪽 메뉴 맨 아래의 「도움말」
- 윈도우: 앱 왼쪽 메뉴 맨 아래의 「도움말」

### 불편한 점 보내기

왼쪽 메뉴 아래의 「불편한 점 보내기」에서 제목과 내용을 쓰고 전송하면 이 저장소에 공개 이슈로 등록됨. 앱은 이 기능을 쓸 때만 GitHub에 연결함

- 공개 범위: 누구나 볼 수 있는 제목과 내용, 보낸 GitHub 계정. 비밀번호나 개인 정보는 입력 금지
- 함께 보내는 정보: 앱 이름과 버전, 운영체제 이름과 버전. 방화벽 상태, 규칙, 앱 목록, 변경 기록은 제외
- 로그인: 처음 보낼 때 브라우저에서 GitHub 로그인 필요
- 로그인 정보 보관: 맥 키체인이나 윈도우 자격 증명 관리자. 쓸 수 없으면 앱이 켜져 있는 동안만 기억
- 쓰던 글: 등록에 성공할 때까지 이 컴퓨터의 앱 설정 폴더에 보관
- 명령(`mallang-firewall`)에는 없는 기능

## 보호 목록

막으면 원격으로 다시 들어오지 못하는 포트와 앱의 목록임. SSH 22번과 원격 데스크톱 3389번은 늘 들어 있고, 나머지는 앱의 보호 목록 화면에서 등록함. 등록하기 전에는 두 포트만 보호됨

- 화면: 보호 대상을 막으려면 포트 번호나 앱 이름을 다시 입력해야 진행
- 명령: 보호 대상을 막는 변경 거절, 목록 바꾸기 불가

## 주의

- 원격으로 접속한 채 포트나 앱을 막을 때의 연결 끊김 위험. 보호 목록 등록이 먼저
- 보호 목록의 범위: 이 앱을 거치는 변경만 해당. 시스템 설정이나 다른 프로그램의 변경은 차단 불가
- 윈도우의 「재부팅까지」 규칙: 부팅 때 예약 작업으로 삭제. 빠른 시작이 켜져 있으면 「종료」 뒤 켜기로는 지워지지 않아 「다시 시작」 필요
- 맥의 모두 차단과 앱 방화벽 끄기: macOS가 은신 모드까지 함께 바꿈. 되돌리면 세 값을 모두 처음대로 복원
- 읽지 못한 윈도우 규칙이나 속성: `not_checked` 목록에 까닭과 함께 표시. 규칙을 통째로 못 읽었거나 이 앱의 규칙을 다 읽지 못했으면 규칙 변경 중단
- SSH로만 접속한 맥: 인증 창을 띄울 수 없어 보기만 가능. 명령 앞에 `sudo`를 붙이면 인증 창 없이 변경 가능하며, 보호 대상을 막는 변경은 `sudo`로도 거절
- 0.1.2 이하를 맥에서 `sudo`로 실행한 적이 있을 때: 변경 기록이 관리자 소유로 남아 앱의 변경 실패. 0.1.3부터는 앱이 안내하는 한 줄을 터미널에서 실행해 복구
- 맥에서 `--with-pf` 없이 본 결과: 포트 규칙과 다른 사용자의 프로그램 제외
- 공유기의 포트 전달과 통신사 차단: 확인 불가

## 확인 범위

2026-12-22에 맥북과 윈도우 컴퓨터에서, 2026-12-26에 가상 컴퓨터(macOS 27.3.1, Windows 11)에서 확인한 결과이며, 그 밖의 동작은 확인했다고 볼 수 없음

### 확인한 것

- 맥: 화면 7개, 포트 규칙(pf) 읽기, 관리자 인증 승인과 취소
- 맥의 실제 변경: 시험 포트 58080 닫기·열기, 방화벽 켜기·끄기, 모두 차단, 은신 모드, 앱 허용·차단과 각각의 되돌리기
- 맥의 보호 대상: 다시 입력, 명령의 거절, 권한을 얻은 뒤 다시 검사해 멈추는 동작
- 윈도우: 화면 7개, 관리자 승인과 취소, 60초 안에 승인하지 않았을 때의 표시
- 윈도우의 실제 변경: 시험 포트 58080 열기·닫기, 앱 허용·차단, 차단 규칙 끄기, 쓰지 않는 도메인 프로필 끄기와 각각의 되돌리기
- 윈도우의 보호 대상: 관리자로 켠 보호 앱의 다시 입력과 명령의 거절
- 재부팅 뒤의 규칙: 맥과 윈도우 모두 「재부팅까지」는 삭제, 「계속」은 유지
- 맥에서 명령을 `sudo`로 실행한 뒤의 앱과 명령, 관리자 소유가 된 기록의 안내와 복구
- 「도움말」이 사용법을 여는 동작: 맥과 윈도우

### 확인하지 못한 것

- 윈도우에서 지금 쓰는 네트워크 프로필의 방화벽 켜기·끄기
- 맥에서 FileVault가 켜진 상태의 재부팅
- 첫 클릭이 사라지던 문제를 고친 뒤의 실제 동작
- 「불편한 점 보내기」의 실제 로그인·등록

## 명령

화면 앱과 [따로 설치하는](#명령-설치) `mallang-firewall`은 AI와 스크립트용 명령임. 표준 출력에 JSON 하나를 내며, 화면과 같은 핵심 기능, 보호 목록, 변경 기록을 씀. AI 연동은 이 명령뿐이고 MCP 서버는 없음. `hossam-firewall`이라는 이름으로 불러도 똑같이 동작함

```sh
mallang-firewall diagnose 8080
```

| 명령 | 하는 일 | 바꿈 |
|:--|:--|:--|
| `mallang-firewall` | 도움말 | |
| `status [--with-pf]` | 상태 요약 | |
| `diagnose <포트> [--with-pf]` | 원인 찾기 | |
| `port list [--with-pf]` | 규칙과 연결 대기 포트 | |
| `port open <포트> [--proto tcp\|udp\|both] [--keep]` | 포트 열기 | ● |
| `port close <포트> [--proto tcp\|udp\|both] [--keep]` | 포트 닫기 | ● |
| `app list` | 앱 허용 목록 | |
| `app allow <경로>` / `app block <경로>` | 앱 허용·차단 | ● |
| `firewall on\|off [--profile domain\|private\|public]` | 방화벽 켜기·끄기 | ● |
| `firewall block-all on\|off` | 모두 차단(맥) | ● |
| `firewall stealth on\|off` | 은신 모드(맥) | ● |
| `history [--limit <수>] [--offset <수>]` | 변경 기록 | |
| `undo <기록 번호>` | 한 건 되돌리기 | ● |
| `protect list` | 보호 목록 보기 | |

- 맥의 `--with-pf`: 관리자 인증을 받아 포트 규칙(pf)까지 읽기
- `--keep`: 재부팅 뒤에도 유지, 없으면 재부팅까지
- 바꾸는 명령: 화면에 뜨는 관리자 인증 창에서 60초 안에 승인 필요

### 종료 코드

| 코드 | 뜻 |
|:--|:--|
| 0 | 성공 |
| 1 | 실행 실패 |
| 2 | 인자 오류 |
| 3 | 보호 목록 때문에 거절 |
| 4 | 인증 취소나 시간 초과 |
| 5 | 다른 곳에서 바뀌어 되돌리지 않음 |

## 빌드

Rust 1.100 이상이 필요하고, 화면은 Node.js도 필요함

```sh
# 명령
cargo build --release

# 화면
cd gui
npx @tauri-apps/cli@2.13.1 build --bundles app   # 맥
npx @tauri-apps/cli@2.13.1 build --no-bundle     # 윈도우
```

| 결과 | 위치 |
|:--|:--|
| 명령 | `target/release/mallang-firewall` |
| 맥 앱 | `target/release/bundle/macos/말랑말랑 방화벽.app` |
| 윈도우 앱 | `target/release/mallang-firewall-gui.exe` |

GitHub Actions의 Build 실행마다 맥 Apple Silicon과 윈도우용 앱과 명령의 압축 파일이 올라감. `v0.1.0`처럼 `v`로 시작하는 태그를 push하면 두 빌드가 모두 성공한 뒤 릴리스도 만듦. 태그와 앱 버전이 다르거나 `.github/release-notes/<태그>.md`가 없으면 실패함

## 라이선스

누구나 무료로 쓸 수 있고, GNU Affero General Public License 3.0 이상(`AGPL-3.0-or-later`)으로 배포함. 전문은 [`LICENSE`](LICENSE)에 있음. 고친 판을 배포하거나 네트워크 서비스로 제공하면 그 소스 코드도 같은 라이선스로 공개해야 함

직접 쓰는 외부 라이브러리는 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)에, 실행 파일에 들어가는 라이브러리 전체의 저작권 표시와 라이선스 원문은 [`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt)에 있음. Rust 표준 라이브러리의 고지는 배포 압축 파일에 함께 든 `COPYRIGHT-library.html`에 있음. `Cargo.lock`이 바뀌면 `node scripts/licenses.mjs`로 다시 만듦

## 문서

- [사용법](https://hossam.kr/apps/mallang-firewall/manual.html): 그림을 보며 따라 하는 설치, 실습, 기능별 설명
- [설계](docs/DESIGN.md)
- [화면 시안](docs/mockup/gui.html): 예시 값만 사용
- [이전 터미널 메뉴 시안](docs/mockup/index.html): 기록용
