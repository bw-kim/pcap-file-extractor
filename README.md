# pcap-file-extractor

대용량 pcap/pcapng에서 **지정한 IP가 주고받은 파일만** 추출하는 파이썬 스크립트입니다.
Wireshark의 "객체 내보내기(Export Objects)" 기능을 함께 설치되는 `tshark`로 실행하므로, Wireshark 화면을 열 필요가 없습니다.

## 준비물

- Python 3.11 이상 (추가 패키지 설치 불필요)
- [Wireshark](https://www.wireshark.org/download.html) (`tshark`, `capinfos` 포함)

Windows 11, Python 3.12, Wireshark 4.2.4에서 확인했습니다. `tshark`가 PATH나 기본 설치 경로(`C:\Program Files\Wireshark`)에 없으면 `--tshark`로 경로를 지정하세요.

## 사용법

### 1. 저장 시간 범위 확인

```powershell
python pcap_extract.py big.pcap --time-only
```

```
First packet time:   2023-11-15 07:13:20.000000
Last packet time:    2023-11-15 07:13:20.000068
```

시각은 실행하는 PC의 현지 시간이며, 파일 전체의 범위입니다.

### 2. 특정 IP의 파일 추출

IP 하나:

```powershell
python pcap_extract.py big.pcap -i 192.168.0.10
```

IP 여러 개나 대역(CIDR), 결과 폴더 지정:

```powershell
python pcap_extract.py big.pcap -i 192.168.0.10 -i 10.0.0.0/24 -o result
```

HTTP만 추출:

```powershell
python pcap_extract.py big.pcap -i 192.168.0.10 -p http
```

HTTPS 복호화(TLS 키 로그 파일이 있을 때):

```powershell
python pcap_extract.py big.pcap -i 192.168.0.10 --keylog sslkeys.log
```

## 옵션

| 옵션 | 설명 |
|---|---|
| `-i`, `--ip` | 대상 IP 또는 CIDR 대역. 여러 번 지정 가능. 출발지나 목적지가 일치하면 대상 |
| `-o`, `--out` | 결과 폴더 (기본: `<pcap이름>_files`). 비어 있지 않으면 중단 |
| `-p`, `--protocols` | 추출할 프로토콜, 쉼표 구분 (기본: `http,smb,ftp-data,tftp,imf,dicom`) |
| `--time-only` | 저장 시간 범위만 확인하고 종료 |
| `--keylog` | HTTPS 복호화용 TLS key log 파일 |
| `--tshark` | `tshark` 실행 파일 경로 |
| `--keep-pcap` | IP로 걸러낸 pcap을 지우지 않고 남김 |

## 결과 구조

```
big_files/
├─ 192.168.0.10/
│  ├─ attachments/   ← 메일 첨부파일, HTTP 업로드(multipart) 안의 파일
│  ├─ http/          ← 주고받은 HTTP 객체
│  └─ imf/           ← 메일 원문(.eml)
└─ files.csv
```

`files.csv` 열: `ip`, `file`, `size`, `sha256`, `extracted_from`(첨부파일을 풀어낸 원본)

통신 시각, 상대 IP·포트, URL은 기록하지 않습니다. 추출된 파일의 생성·수정 시각은 추출한 시각입니다.

## 동작 순서

1. `capinfos`로 저장 시간 범위를 출력합니다.
2. `tshark`로 지정한 IP의 패킷만 임시 pcap으로 거릅니다.
3. 걸러낸 파일에서 객체를 추출합니다.
4. 메일과 HTTP 업로드 본문에서 첨부파일을 풀어냅니다.

## 한계

- HTTPS, SMTPS, 암호화된 SMB 등 암호화 트래픽은 추출되지 않습니다(HTTPS는 `--keylog`로 시도 가능).
- HTTP/2, HTTP/3 객체는 추출 대상이 아닙니다.
- `tshark`는 큰 파일에서 메모리를 많이 씁니다. 부족하면 `editcap -c`로 나눠 실행할 수 있지만, 분할 경계에 걸친 파일은 깨질 수 있습니다.
- 걸러낸 임시 pcap을 저장할 디스크 여유 공간이 필요합니다.
- 작은 합성 pcap으로 HTTP 다운로드·업로드, SMTP 첨부, IPv4 IP·대역 구분을 확인했습니다. IPv6, HTTPS 복호화, SMB·FTP·TFTP·DICOM, 실제 대용량 파일은 확인하지 않았습니다.

## 주의

- 추출한 파일에는 악성코드가 있을 수 있습니다. 바로 열거나 실행하지 마세요.
- 분석 권한이 있는 캡처 파일에만 사용하세요. pcap과 추출 결과에는 개인정보가 포함될 수 있으니 저장소에 올리지 마세요.
