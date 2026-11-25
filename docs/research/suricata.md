# Suricata 조사

> 담당: 개발 C · 화이트보드 "조사해야 할"
> 목적: 살 붙이기 "Suricata TLS 지문" Issue의 기초 자료
> 표시: **[이미지 실행]** 공식 이미지 `jasonish/suricata:8.0`으로 돌린 결과 · **[실행]** Ubuntu 패키지(7.0.3)로 돌린 결과 · **[출처]** 공식 문서·저장소 원본 파일 · **[추정]** 출처·실행 근거 없이 판단한 내용
> **공식 이미지 확인 결과는 8절**, 원본 출력은 부록 B-3
> 실행 결과 원본 전체는 **부록 B**에 붙임. 본문의 실행 결과는 부록 B에서 옮긴 것

---

## 0. 요약

| 항목 | 결론 | 근거 |
|---|---|---|
| Docker 설정 | `jasonish/suricata` + `--net=host` + `--cap-add net_admin, net_raw, sys_nice` + `-i <인터페이스>` | [출처] |
| http·tls만 남기기 | `eve-log.types`에 `http`, `tls`만 넣으면 그 두 종류만 나옴 | [실행] |
| xff 기록 | `eve-log.xff.enabled: yes`면 `http.xff`와 최상위 `xff` 필드가 생김 (기본값 `no`) | [실행] [출처] |
| JA3 | HTTPS 연결의 `tls.ja3`, `tls.ja3s`에 찍힘. HTTP 연결엔 없음. 도구마다 값이 다름 | [실행] |
| **JA3/JA4 설정 필수** | 룰 없이 돌릴 때 설정을 안 쓰면: 8.0은 **JA4만 나오고 JA3는 안 나옴**, 7.0.3은 둘 다 안 나옴 → 둘 다 `yes`로 명시 | [이미지 실행] [실행] [출처] |
| **JA4** | **`jasonish/suricata:8.0`(8.0.8)에서 찍히는 것 확인** (curl `t13i3111h2_e8f1e7e78f70_b26ce05bbdd6`). 7.0.3에는 기능 자체가 없음 | [이미지 실행] [출처] [실행] |
| **설정 파일 마운트** | 이미지가 시작할 때 `/etc/suricata` 소유자를 바꾸려 해서, 설정 파일을 `:ro`로 마운트하면 **바로 종료됨** → 폴더로 마운트 | [이미지 실행] |
| HTTPS의 http 내용 | HTTPS 요청의 URL·UA는 eve.json에 안 나옴 (암호화) | [실행] |
| 룰 없이 기록만 | 가능. `-S /dev/null`, `--disable-detection` 둘 다 http·tls 기록, alert 0건 | [실행] |

### 실험 환경
- 처음에는 Docker 레지스트리 접속이 막혀 있어서 Ubuntu 24.04 패키지 **Suricata 7.0.3**으로 실험함 (1~6절의 [실행]). 이후 공식 이미지로 다시 확인함 (8절의 [이미지 실행])
- 구성: 클라이언트 → nginx(8080 HTTP / 8443 HTTPS, **팀 nginx.conf 수정본**, ModSecurity 문서 2-3) → 실험용 백엔드(127.0.0.1:3000). 루프백(`lo`)을 감시
- 실험 PC에는 이번 실험과 무관한 루프백 통신도 있어서, eve.json은 실험 포트(8080, 8443, 3000)만 `jq`로 골라서 보여 줌 (명령에 필터가 그대로 보임)
- 로그의 IP는 `127.0.0.1`(실험 PC 자기 자신)과 `198.51.100.23`(문서용 예약 IP, RFC 5737)뿐. **팀원 실제 IP 없음**
- **추가 (15:00 이후)**: Docker Hub 접속을 허용받아 **공식 이미지 `jasonish/suricata:8.0`으로 다시 확인함** → 8절. Ubuntu 결과와 다른 곳은 8절 기준이 맞음. 이미지 실험 로그의 `172.18.0.x`는 실험 PC 안의 Docker 내부 주소

---

## 1. Docker에서 패킷을 보게 하는 설정

### 1-1. 필수 설정 [출처: jasonish/docker-suricata README 원문]
README 예시 그대로:
```
docker run --rm -it --net=host \
    --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice \
    -v $(pwd)/logs:/var/log/suricata \
    jasonish/suricata:latest -i <interface>
```
- 태그: `latest` = 최신 릴리스(현재 8.0), `8.0`, `7.0`, 고정 버전 태그도 있음
- `--net=host`: 호스트 인터페이스를 보기 위함
- capability 3개(`sys_nice`, `net_admin`, `net_raw`)가 있으면 root 권한을 버리고 실행함
- `/var/log/suricata`가 볼륨으로 노출됨 → 호스트 폴더로 마운트
- `/etc/suricata`를 마운트하면 첫 실행 때 기본 설정이 채워지고, 이후 그 설정을 고쳐서 씀
- 마운트한 파일 소유자 문제는 `PUID`/`PGID`로 맞춤

### 1-2. compose 초안
```yaml
  suricata:
    image: jasonish/suricata:8.0
    network_mode: host
    cap_add: [net_admin, net_raw, sys_nice]
    command: -c /etc/suricata/xetra.yaml -i ${SURICATA_IFACE} -S /dev/null -k none   # 우리 설정 + 룰 없이 (4절)
    environment:
      PUID: "1000"
      PGID: "1000"
    volumes:
      - ./suricata/etc:/etc/suricata                 # 폴더로 마운트 (파일 :ro 마운트는 실패, 8-1)
      - ./logs/suricata:/var/log/suricata
```
- `.env`에 `SURICATA_IFACE=eth0` 등 (이름은 `ip -br a`로 확인)

### 1-3. 어느 인터페이스를 볼까

| 인터페이스 | 보이는 것 | 판단 |
|---|---|---|
| 외부 NIC (`eth0` 등) 또는 VPN (`wg0`, `tailscale0` 등) | 공격자 → nginx(80/8443) | **권장** [추정] |
| Docker 브리지 (`docker0`, `br-xxxx`) | nginx → juice-shop(3000) 내부 구간 | 출발지가 nginx 컨테이너 IP. 같은 요청이 두 번 세어짐 |

실험에서 확인된 것 [실행] (부록 B-1의 1절): 루프백은 두 구간이 다 보여서 **한 요청이 8080과 3000에서 두 번** 기록됨. HTTPS로 들어온 요청도 nginx가 풀어서 3000으로 넘기는 구간은 평문이라 URL·UA가 보임
```
$ jq -c '... | select(.event_type=="http") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' /var/log/xetra/suricata/eve.json
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1"}
{"dest_port":8080,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23"}
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1"}
{"dest_port":3000,"url":"/","ua":"Python-urllib/3.13","xff":"127.0.0.1"}
```
- 8080 줄: 클라이언트가 보낸 XFF(`198.51.100.23`)가 그대로 찍힘
- 3000 줄: **팀 nginx.conf의 `proxy_set_header X-Forwarded-For $remote_addr;`가 XFF를 nginx가 본 실제 접속 IP로 덮어씀** (실험에서는 `127.0.0.1`). 공격자가 XFF를 위조해도 내부 구간에는 진짜 IP가 들어감
- → 외부 인터페이스만 보거나, 워커에서 nginx 포트(`dest_port` 8080/8443) 줄만 쓰기

---

## 2. eve.json에 http, tls만 남기기 + xff

### 2-1. 설정 (실험에 쓴 suricata.yaml 전체) [실행]
```yaml
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[127.0.0.0/8]"
    EXTERNAL_NET: "any"
default-log-dir: /var/log/xetra/suricata

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
      detection-ports:
        dp: 443, 8443
      ja3-fingerprints: yes
      ja4-fingerprints: yes

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      xff:
        enabled: yes
        mode: extra-data
        deployment: reverse
        header: X-Forwarded-For
      types:
        - http:
            extended: yes
        - tls:
            extended: yes

af-packet:
  - interface: lo
    cluster-id: 99
    cluster-type: cluster_flow

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes
```
- 실제 배포: `HOME_NET`은 서버 대역, `default-log-dir`은 `/var/log/suricata`, 인터페이스는 1-3에서 고른 것으로 바꿈
- 이미지 기본 suricata.yaml을 통째로 바꾸기보다 `outputs.eve-log`와 `app-layer.protocols.tls` 부분만 고치는 것을 권장 [추정]

**`types`**: `http`, `tls`만 넣음 → `flow`, `stats`, `fileinfo`, `dns`, `alert` 등은 안 나옴. 설계 문서의 "flow, stats, fileinfo 제외"를 설정 단계에서 처리 [실행: 실험 포트 이벤트가 `4 http`, `2 tls`뿐]

**`tls`** [출처: suricata.yaml.in 원문]
- `extended: yes` → 추가 정보 기록
- `custom`으로 필드를 고를 수 있고, **custom을 켜면 extended는 꺼짐** ("WARNING: enabling custom disables extended logging")
- custom 목록 원문: `subject, issuer, session_resumed, serial, fingerprint, sni, version, not_before, not_after, certificate, chain, ja3, ja3s, ja4, subjectaltname, client, client_certificate, client_chain, client_alpns, server_alpns, client_handshake, server_handshake`

**`xff`** [출처: suricata.yaml.in 원문]
- 기본값 `enabled: no`
- `mode`: `extra-data`(필드 추가) 또는 `overwrite`(출발지·목적지 IP를 헤더 값으로 덮어씀)
- `deployment`: `reverse`면 헤더의 **마지막** IP, `forward`면 **첫** IP
- 우리는 `extra-data` 권장: 원래 IP(`src_ip`)를 지우지 않고 XFF를 따로 남김 [추정]

### 2-2. 실행 결과 [실행] (부록 B-1의 1절)

기동:
```
$ sudo suricata -c /home/claude/lab/suricata.yaml --pcap=lo -k none -S /dev/null
i: suricata: This is Suricata version 7.0.3 RELEASE running in SYSTEM mode
W: counters: stats are enabled but no loggers are active
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
...
i: threads: Threads created -> RX: 1 W: 2 FM: 1 FR: 1   Engine started.
```
- 루프백(`lo`)은 MTU가 커서 af-packet이 실패해 pcap 모드로 실험함 [실행]
  ```
  E: af-packet: lo: Frame size bigger than block size
  E: af-packet: lo: ring parameters are incorrect. Please file a bug report
  ```
  외부 NIC에서는 af-packet이 정상일 것으로 봄 [추정]
- `-k none`: 루프백 체크섬 오프로드 때문에 체크섬 검사를 끔 [실행]

이벤트 종류:
```
$ jq -r 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | .event_type' /var/log/xetra/suricata/eve.json | sort | uniq -c
      4 http
      2 tls
```

**http 원본 한 줄** (HTTP 8080, xff 포함):
```json
{"timestamp":"2026-11-25T14:48:09.683240+0900","flow_id":388836972462042,"in_iface":"lo","event_type":"http","src_ip":"127.0.0.1","src_port":41336,"dest_ip":"127.0.0.1","dest_port":8080,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":30},"xff":"198.51.100.23"}
```
- `timestamp`: **시간대 포함, 마이크로초 단위** → 한국 시간 ms 정규화가 쉬움
- XFF가 `http.xff`와 최상위 `xff` 두 곳에 들어감
- URL은 인코딩된 그대로(`%27`)

---

## 3. JA3/JA4 지문

### 3-1. 켜는 설정 [출처: suricata.yaml.in 원문]
```yaml
    tls:
      ...
      # Generate JA3/JA4 fingerprints from client hello. If not specified it
      # will be disabled by default, but enabled if rules require it.
      #ja3-fingerprints: auto
      #ja4-fingerprints: auto
```
→ **지정하지 않으면 꺼져 있고, 룰이 필요로 할 때만 켜짐.** 우리는 룰 없이 돌리므로 반드시 `yes`로 써야 함

**실험으로 확인** [실행] (부록 B-1의 3절): 두 줄만 지우고 룰 없이 HTTPS 요청
```
$ diff /home/claude/lab/suricata.yaml /home/claude/lab/suricata-nofp.yaml
17,18d16
<       ja3-fingerprints: yes
<       ja4-fingerprints: yes

$ jq -c 'select(.event_type=="tls" and .dest_port==8443) | {dest_port, tls}' /var/log/xetra/suricata/eve.json
{"dest_port":8443,"tls":{"version":"TLS 1.3"}}
```
→ **ja3 필드 자체가 없음**

### 3-2. 실행 결과: HTTPS에서 JA3 찍힘 [실행] (부록 B-1의 1절)

**tls 원본 한 줄** (curl → HTTPS 8443):
```json
{"timestamp":"2026-11-25T14:48:09.692034+0900","flow_id":424456965050879,"in_iface":"lo","event_type":"tls","src_ip":"127.0.0.1","src_port":47246,"dest_ip":"127.0.0.1","dest_port":8443,"proto":"TCP","pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"78f0dc5ac5b19daf131a133cfdee9691","string":"771,4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255,11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24-256-257-258-259-260,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"}}}
```

**도구마다 JA3가 다름** (같은 PC, 같은 서버):
```
$ jq -c '... | select(.event_type=="tls") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' /var/log/xetra/suricata/eve.json
{"dest_port":8443,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":null}    ← curl
{"dest_port":8443,"ja3":"dbb158bbf02cb040164d288c9b1d8492","ja4":null}    ← Python urllib
```
- 같은 값이 앞의 실험(14:26)과 이번 실험(14:48)에서 똑같이 나옴 → 같은 도구면 지문이 안정적
- 도구가 바뀌면 지문이 바뀌고, 같은 도구면 IP가 바뀌어도 지문이 같을 것 → `same_tls_fp`(IP 연결 의심)에 쓸 수 있음 [추정: 다른 IP에서는 실험 못 함]

### 3-3. HTTPS일 때만 나오는 점 [실행] (부록 B-1의 2절)
```
$ jq -c 'select(.dest_port==8080 or .dest_port==8443) | {event_type, dest_port, url:.http.url, ja3:.tls.ja3.hash}' /var/log/xetra/suricata/eve.json
{"event_type":"http","dest_port":8080,"url":"/?mode=nodetect","ja3":null}
{"event_type":"tls","dest_port":8443,"url":null,"ja3":"78f0dc5ac5b19daf131a133cfdee9691"}
```
- **HTTP(8080)** → `http` 이벤트만, JA3 없음
- **HTTPS(8443)** → `tls` 이벤트만, URL·UA 없음 (8443번의 `http` 이벤트는 한 건도 없음)

**→ 팀 결정 필요**: JA3/JA4로 IP 연결을 하려면 공격자가 **HTTPS로 접속**해야 함
- nginx 8443 열기(ModSecurity 문서 2-3 수정본에 이미 들어감, 인증서는 이미지가 자동 생성) + ARTEX 대상 URL을 `https://`로
- 요청 내용(URL·UA)은 nginx 접근 로그에서 가져오므로 손해 없음
- Suricata `http` 이벤트는 nginx 로그와 같은 요청이므로 상관 룰 집계에서 빼야 함 (설계 문서: `source='web'`만 셈)

### 3-4. JA4 [출처] [실행]
- Suricata ChangeLog: `8.0.0-beta1 -- 2025-04-08` 항목에 **"Feature #6379: ja4: support for TLS and QUIC"** [출처]
- 실험한 7.0.3은 `ja4-fingerprints: yes`를 넣어도 `ja4` 필드가 없음 (`"ja4":null`) [실행]
- 빌드 기능 목록에도 없음 [실행]
  ```
  $ suricata --build-info | grep -E 'Features|^This is'
  This is Suricata version 7.0.3 RELEASE
  Features: NFQ PCAP_SET_BUFF AF_PACKET HAVE_PACKET_FANOUT LIBCAP_NG LIBNET1.1 HAVE_HTP_URI_NORMALIZE_HOOK PCRE_JIT HAVE_NSS HTTP2_DECOMPRESSION HAVE_LUA HAVE_LUAJIT HAVE_LIBJANSSON TLS TLS_C11 MAGIC RUST 
  ```
- → **`jasonish/suricata:8.0` 이미지 사용**. 이미지(8.0.8)에서 `tls.ja4`가 찍히는 것 확인함 (8-2)
- JA4는 `a_b_c` 형식이라 도구가 cipher 순서를 섞어도 a·c 부분은 유지되는 경향이 있어 JA3보다 IP 연결에 유리 [출처: JA4 명세]

---

## 4. 룰 없이 기록만 하는 상태로 돌릴 수 있는지

**결론: 가능하다. 두 방법 모두 http·tls 기록을 확인했다.** [실행]

| 방법 | 옵션 | `suricata --help` 설명 (원문) |
|---|---|---|
| A | `-S /dev/null` | `-S <path> : path to signature file loaded exclusively (optional)` |
| B | `--disable-detection` | `--disable-detection : disable detection engine` |

- 방법 A 결과: 2-2, 3-2 (http 4건, tls 2건) + `alert` 0건
  ```
  $ jq -c 'select(.event_type=="alert")' /var/log/xetra/suricata/eve.json | wc -l
  0
  ```
- 방법 B 결과: 3-3

**권장: 방법 A (`-S /dev/null`)** [추정]
- 나중에 설계 문서의 "alert(룰 등급 따름, 선택)"를 쓰려면 `/dev/null` 자리에 룰 파일만 넣으면 됨
- 방법 B는 룰을 넣어도 동작하지 않아 나중에 헷갈릴 수 있음
- **주의**: 룰이 없으니 JA3/JA4는 3-1처럼 반드시 `yes`로 켜야 함 [실행]

---

## 5. 워커로 넘길 때 정리 (제안) [추정]

| eve 필드 | 우리 필드 | 메모 |
|---|---|---|
| `timestamp` | `time` | 시간대 있음 → KST ms 변환 |
| `src_ip` | `c_ip` | |
| `xff` | | 8080/8443 줄에서만 의미 있음 (1-3) |
| `tls.ja3.hash` | 지문 | |
| `tls.ja4` | 지문 | 8.0에서 확인 후 |
| `tls.sni` | | 실험은 IP로 접속해서 없음. 도메인 접속이면 나옴 |
| `flow_id` | | 같은 연결 묶기 |
| `http.*` | `source='suricata'` | nginx 로그와 중복 → 상관 룰 집계 제외 |

- `same_tls_fp`(weak): 서로 다른 `c_ip`가 같은 `ja4`(없으면 `ja3.hash`)를 일정 시간 안에 보이면 연결 의심
- curl·Python처럼 흔한 클라이언트는 많은 사람이 같은 지문을 가짐 → 지문만으로는 weak 유지 (설계 문서와 같음)

## 6. 살 붙이기 Issue로 넘길 것

1. **[infra] Suricata 컨테이너 추가 + 감시 인터페이스 결정**: 1-2, 1-3
2. **[infra] suricata.yaml: http·tls만, xff, JA3/JA4 `yes`, 룰 없음(`-S /dev/null`)**: 2-1, 3-1, 4
3. **[infra] ARTEX 대상을 https(8443)로** (팀 결정): 3-3
4. **[worker] eve.json 수집 (http·tls만, nginx 포트 줄만, 중복 집계 방지)**: 1-3, 5
5. **[worker] same_tls_fp 탐지기**: 5

## 7. 확인 결과 (공식 이미지)

- [x] `tls.ja4` 필드가 실제로 찍히는지 → **찍힘** (8-2)
- [x] 이미지에서 룰 없이 기록만 → `-S /dev/null`, `--disable-detection` 둘 다 됨 (8-2, 8-4)
- [x] 설정을 지웠을 때 기본 동작 → 8.0은 JA4만 나옴 (8-3)
- [ ] 외부 NIC / VPN 인터페이스에서 실제 공격자 IP가 보이는지 (실험은 Docker 브리지에서만 함, 팀 PC 필요)
- [ ] 다른 IP·같은 도구에서 JA3/JA4가 같은지 (다른 기기 필요)

## 8. 공식 이미지 확인 결과 [이미지 실행]

구성: ModSecurity 문서 8절과 같은 컨테이너들(Juice Shop + ModSecurity 이미지 + 우리 nginx.conf 수정본)에 `jasonish/suricata:8.0`을 `--net=host`로 붙이고 Docker 브리지(`br-21fc1d2a781f`)를 감시. 원본 출력 전체는 부록 B-3

### 8-1. 기동
```
$ sudo docker run --rm --entrypoint suricata jasonish/suricata:8.0 --build-info | grep -E '^This is|Features'
This is Suricata version 8.0.8 RELEASE
Features: NFQ PCAP_SET_BUFF AF_PACKET HAVE_PACKET_FANOUT LIBCAP_NG LIBNET1.1 HAVE_HTP_URI_NORMALIZE_HOOK PCRE_JIT HAVE_NSS HTTP2_DECOMPRESSION HAVE_LUA HAVE_JA3 HAVE_JA4 HAVE_LIBJANSSON TLS TLS_C11 MAGIC RUST POPCNT64 
```
→ `HAVE_JA4` 있음 (7.0.3에는 없었음)

**설정 파일을 `:ro`로 마운트하면 실패**
```
$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suricata-xetra.yaml:/etc/suricata/xetra.yaml:ro -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f -S /dev/null -k none
$ sudo docker logs xetra-suri
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
chown: changing ownership of '/etc/suricata/xetra.yaml': Read-only file system
```
→ 컨테이너가 바로 종료되고 eve.json이 안 생김

**폴더로 마운트하면 성공** (빈 폴더면 기본 설정 파일이 채워짐)
```
$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suri-etc:/etc/suricata -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f -S /dev/null -k none
$ sudo docker logs xetra-suri
Creating /etc/suricata/classification.config.
Creating /etc/suricata/reference.config.
Creating /etc/suricata/suricata.yaml.
Creating /etc/suricata/threshold.config.
Creating /etc/suricata/update.yaml.
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
i: suricata: This is Suricata version 8.0.8 RELEASE running in SYSTEM mode
i: pgsql: Protocol detector and parser enabled by default for PGSQL.
i: stream-tcp: stream.reassembly.depth set to unlimited by default
W: counters: stats are enabled but no loggers are active
i: threads: Threads created -> W: 2 FM: 1 FR: 1   Engine started.
```

### 8-2. JA3·JA4 한 줄 예시 (룰 없이 `-S /dev/null`)
**tls 원본 한 줄** (curl → HTTPS 8443):
```json
{"timestamp":"2026-11-25T06:05:06.227884+0000","flow_id":681617493174231,"in_iface":"br-21fc1d2a781f","event_type":"tls","src_ip":"172.18.0.1","src_port":57396,"dest_ip":"172.18.0.3","dest_port":8443,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"78f0dc5ac5b19daf131a133cfdee9691","string":"771,4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255,11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24-256-257-258-259-260,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"},"ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6","client_alpns":["h2","http/1.1"]}}
```
지문만:
```
$ jq -c '... | select(.event_type=="tls") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' eve.json
{"dest_port":8443,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6"}    ← curl
{"dest_port":8443,"ja3":"dbb158bbf02cb040164d288c9b1d8492","ja4":"t13i171000_ab0a1bf427ad_8e6e362c5eac"}    ← Python urllib
$ jq -c 'select(.event_type=="alert")' eve.json | wc -l
0
```
- `tls.ja4`는 **문자열 하나** (`tls.ja3`처럼 hash/string 객체가 아님)
- JA3 값이 Ubuntu 7.0.3 실험과 **똑같음** → 같은 도구면 Suricata 버전과 상관없이 같은 지문
- JA4의 `t13i`: TLS 1.3, `i` = SNI 없음(IP로 접속). 도메인으로 접속하면 `d`가 됨 [출처: JA4 명세]
- HTTP(8080) 요청 → `http` 이벤트, 지문 없음 / HTTPS(8443) 요청 → `tls` 이벤트, URL 없음 (8-4) → **HTTPS일 때만 지문이 나오는 것 이미지에서도 같음**

### 8-3. ja3/ja4-fingerprints 설정을 지웠을 때 (8.0)
```
$ diff suricata-xetra.yaml suricata-nofp.yaml
17,18d16
<       ja3-fingerprints: yes
<       ja4-fingerprints: yes
$ jq -c 'select(.event_type=="tls" and .dest_port==8443) | {dest_port, tls}' eve.json
{"dest_port":8443,"tls":{"version":"TLS 1.3","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6","client_alpns":["h2","http/1.1"]}}
```
→ **8.0은 설정 없이도 JA4는 나오고 JA3는 안 나옴** (7.0.3은 둘 다 안 나왔음, 3-1). 둘 다 쓰려면 `yes`로 명시

### 8-4. 방법 B(`--disable-detection`)
```
{"event_type":"http","dest_port":8080,"url":"/?mode=nodetect","ja3":null,"ja4":null}
{"event_type":"tls","dest_port":8443,"url":null,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6"}
```

### 8-5. Docker 브리지에서 본 http 이벤트와 XFF
```
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1"}
{"dest_port":8080,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23"}
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1"}
{"dest_port":3000,"url":"/","ua":"Python-urllib/3.13","xff":"172.18.0.1"}
```
- Docker 브리지를 보면 nginx 앞(8080)과 nginx → Juice Shop(3000) 두 구간이 다 보임 → **같은 요청이 두 번** (1-3과 같음)
- 3000 구간의 XFF는 팀 nginx.conf가 넣은 nginx 쪽 접속 IP(`172.18.0.1`)
- `src_ip`가 `172.18.0.1`인 것은 실험 PC 자신에서 공개 포트로 접속해서 Docker가 중계했기 때문. 다른 기기에서 접속할 때 실제 IP가 보이는지는 팀 PC에서 확인 필요 [추정]
- 컨테이너 안 시간대가 UTC라 `timestamp`가 `+0000`으로 찍힘. 시간대가 붙어 있어서 변환만 하면 문제없음

## 참고 자료 (원본 파일을 직접 받아 확인)

- Suricata Docker 이미지 (커밋 `89b7c2f`, 2026-11-18): https://github.com/jasonish/docker-suricata — `README.md`
- Suricata (커밋 `820fa84`, 2026-11-23): https://github.com/OISF/suricata — `suricata.yaml.in`, `ChangeLog`
- Suricata EVE JSON 출력 문서: https://docs.suricata.io/en/latest/output/eve/eve-json-output.html
- JA4+ 명세: https://github.com/FoxIO-LLC/ja4

---

## 부록 B. 실행 원본

### B-1. 전체 실행 출력 (`run-suricata.sh`, 가공 없음)
````
########## 0. 환경

$ date
Wed Nov 25 14:47:55 KST 2026

$ suricata -V
This is Suricata version 7.0.3 RELEASE

$ suricata --build-info | grep -E 'Features|^This is'
This is Suricata version 7.0.3 RELEASE
Features: NFQ PCAP_SET_BUFF AF_PACKET HAVE_PACKET_FANOUT LIBCAP_NG LIBNET1.1 HAVE_HTP_URI_NORMALIZE_HOOK PCRE_JIT HAVE_NSS HTTP2_DECOMPRESSION HAVE_LUA HAVE_LUAJIT HAVE_LIBJANSSON TLS TLS_C11 MAGIC RUST 

$ suricata --help | grep -E 'disable-detection|^\s*-S '
suricata: unrecognized option '--help'
	-S <path>                            : path to signature file loaded exclusively (optional)
	--disable-detection                  : disable detection engine

$ cat /home/claude/lab/suricata.yaml
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[127.0.0.0/8]"
    EXTERNAL_NET: "any"
default-log-dir: /var/log/xetra/suricata

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
      detection-ports:
        dp: 443, 8443
      ja3-fingerprints: yes
      ja4-fingerprints: yes

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      xff:
        enabled: yes
        mode: extra-data
        deployment: reverse
        header: X-Forwarded-For
      types:
        - http:
            extended: yes
        - tls:
            extended: yes

af-packet:
  - interface: lo
    cluster-id: 99
    cluster-type: cluster_flow

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes

########## 1. 방법 A: 룰 없이 (-S /dev/null), JA3/JA4 설정 yes

$ sudo suricata -c /home/claude/lab/suricata.yaml --pcap=lo -k none -S /dev/null
i: suricata: This is Suricata version 7.0.3 RELEASE running in SYSTEM mode
W: counters: stats are enabled but no loggers are active
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: NIC offloading: RX SET TX SET. Run: ethtool -K lo rx off tx off
W: ioctl: lo: NIC offloading: SG: SET, GRO: unset, LRO: unset, TSO: unset, GSO: unset. Run: ethtool -K lo sg off gro off lro off tso off gso off
i: threads: Threads created -> RX: 1 W: 2 FM: 1 FR: 1   Engine started.

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)' -H 'X-Forwarded-For: 198.51.100.23'
200

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
200

$ python3 -I -c "import ssl,urllib.request;ctx=ssl._create_unverified_context();print(urllib.request.urlopen('https://127.0.0.1:8443/',context=ctx).status)"
200

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000)' /var/log/xetra/suricata/eve.json
{"timestamp":"2026-11-25T14:48:09.683096+0900","flow_id":397793124645820,"in_iface":"lo","event_type":"http","src_ip":"127.0.0.1","src_port":40044,"dest_ip":"127.0.0.1","dest_port":3000,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":30},"xff":"127.0.0.1"}
{"timestamp":"2026-11-25T14:48:09.683240+0900","flow_id":388836972462042,"in_iface":"lo","event_type":"http","src_ip":"127.0.0.1","src_port":41336,"dest_ip":"127.0.0.1","dest_port":8080,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":30},"xff":"198.51.100.23"}
{"timestamp":"2026-11-25T14:48:09.695193+0900","flow_id":450058836007910,"in_iface":"lo","event_type":"http","src_ip":"127.0.0.1","src_port":40056,"dest_ip":"127.0.0.1","dest_port":3000,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1","http_content_type":"application/json","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":30},"xff":"127.0.0.1"}
{"timestamp":"2026-11-25T14:48:09.692034+0900","flow_id":424456965050879,"in_iface":"lo","event_type":"tls","src_ip":"127.0.0.1","src_port":47246,"dest_ip":"127.0.0.1","dest_port":8443,"proto":"TCP","pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"78f0dc5ac5b19daf131a133cfdee9691","string":"771,4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255,11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24-256-257-258-259-260,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"}}}
{"timestamp":"2026-11-25T14:48:09.770478+0900","flow_id":471443657526286,"in_iface":"lo","event_type":"tls","src_ip":"127.0.0.1","src_port":47260,"dest_ip":"127.0.0.1","dest_port":8443,"proto":"TCP","pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"dbb158bbf02cb040164d288c9b1d8492","string":"771,4866-4867-4865-49196-49200-49195-49199-52393-52392-49188-49192-49187-49191-159-158-107-103,65281-11-10-35-22-23-13-43-45-51,4588-29-23-30-24-25-256-257,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"}}}
{"timestamp":"2026-11-25T14:48:09.777481+0900","flow_id":521429317247786,"in_iface":"lo","event_type":"http","src_ip":"127.0.0.1","src_port":40064,"dest_ip":"127.0.0.1","dest_port":3000,"proto":"TCP","pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"127.0.0.1","url":"/","http_user_agent":"Python-urllib/3.13","xff":"127.0.0.1","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":74},"xff":"127.0.0.1"}

$ jq -r 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | .event_type' /var/log/xetra/suricata/eve.json | sort | uniq -c
      4 http
      2 tls

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="http") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' /var/log/xetra/suricata/eve.json
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1"}
{"dest_port":8080,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23"}
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"127.0.0.1"}
{"dest_port":3000,"url":"/","ua":"Python-urllib/3.13","xff":"127.0.0.1"}

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="tls") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' /var/log/xetra/suricata/eve.json
{"dest_port":8443,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":null}
{"dest_port":8443,"ja3":"dbb158bbf02cb040164d288c9b1d8492","ja4":null}

$ jq -c 'select(.event_type=="alert")' /var/log/xetra/suricata/eve.json | wc -l
0

########## 2. 방법 B: --disable-detection

$ sudo suricata -c /home/claude/lab/suricata.yaml --pcap=lo -k none --disable-detection
i: suricata: This is Suricata version 7.0.3 RELEASE running in SYSTEM mode
W: counters: stats are enabled but no loggers are active
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: NIC offloading: RX SET TX SET. Run: ethtool -K lo rx off tx off
W: ioctl: lo: NIC offloading: SG: SET, GRO: unset, LRO: unset, TSO: unset, GSO: unset. Run: ethtool -K lo sg off gro off lro off tso off gso off
i: threads: Threads created -> RX: 1 W: 2 FM: 1 FR: 1   Engine started.

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?mode=nodetect' -H 'Host: shop.test'
200

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/' -H 'Host: shop.test'
200

$ jq -c 'select(.dest_port==8080 or .dest_port==8443) | {event_type, dest_port, url:.http.url, ja3:.tls.ja3.hash}' /var/log/xetra/suricata/eve.json
{"event_type":"http","dest_port":8080,"url":"/?mode=nodetect","ja3":null}
{"event_type":"tls","dest_port":8443,"url":null,"ja3":"78f0dc5ac5b19daf131a133cfdee9691"}

########## 3. ja3/ja4-fingerprints 설정을 지우고 룰 없이

$ diff /home/claude/lab/suricata.yaml /home/claude/lab/suricata-nofp.yaml
17,18d16
<       ja3-fingerprints: yes
<       ja4-fingerprints: yes

$ sudo suricata -c /home/claude/lab/suricata-nofp.yaml --pcap=lo -k none -S /dev/null
i: suricata: This is Suricata version 7.0.3 RELEASE running in SYSTEM mode
W: counters: stats are enabled but no loggers are active
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: failed to set SIOCETHTOOL ioctl: Operation not supported
W: ioctl: lo: NIC offloading: RX SET TX SET. Run: ethtool -K lo rx off tx off
W: ioctl: lo: NIC offloading: SG: SET, GRO: unset, LRO: unset, TSO: unset, GSO: unset. Run: ethtool -K lo sg off gro off lro off tso off gso off
i: threads: Threads created -> RX: 1 W: 2 FM: 1 FR: 1   Engine started.

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/' -H 'Host: shop.test'
200

$ jq -c 'select(.event_type=="tls" and .dest_port==8443) | {dest_port, tls}' /var/log/xetra/suricata/eve.json
{"dest_port":8443,"tls":{"version":"TLS 1.3"}}
````

### B-2. 실험용 스크립트 (`run-suricata.sh`)

```bash
#!/bin/bash
# Suricata 실험 전체 재실행. 출력은 가공 없이 남긴다.
# 실험 PC에는 이번 실험과 무관한 루프백 통신도 있어서, eve.json은
# 실험 포트(8080 nginx HTTP, 8443 nginx HTTPS, 3000 백엔드)만 jq로 골라 보여 준다.
LAB=/home/claude/lab
EVE=/var/log/xetra/suricata/eve.json
PORTS='select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000)'
run() { echo; echo "\$ $*"; eval "$@" 2>&1; }
start_suri() {  # $1 = 설정 파일, $2 = 추가 옵션
  sudo pkill suricata 2>/dev/null; sleep 2; sudo rm -f /var/log/xetra/suricata/*
  echo; echo "\$ sudo suricata -c $1 --pcap=lo -k none $2"
  (sudo timeout 40 suricata -c $1 --pcap=lo -k none $2 > /tmp/suri-run.log 2>&1 &)
  sleep 12; cat /tmp/suri-run.log
}
traffic() {
  run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)' -H 'X-Forwarded-For: 198.51.100.23'"
  run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'"
  run "python3 -I -c \"import ssl,urllib.request;ctx=ssl._create_unverified_context();print(urllib.request.urlopen('https://127.0.0.1:8443/',context=ctx).status)\""
  sleep 8
}

echo "########## 0. 환경"
run "date"
run "suricata -V"
run "suricata --build-info | grep -E 'Features|^This is'"
run "suricata --help | grep -E 'disable-detection|^\s*-S '"
run "cat $LAB/suricata.yaml"

echo; echo "########## 1. 방법 A: 룰 없이 (-S /dev/null), JA3/JA4 설정 yes"
start_suri $LAB/suricata.yaml "-S /dev/null"
traffic
run "jq -c '$PORTS' $EVE"
run "jq -r '$PORTS | .event_type' $EVE | sort | uniq -c"
run "jq -c '$PORTS | select(.event_type==\"http\") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' $EVE"
run "jq -c '$PORTS | select(.event_type==\"tls\") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' $EVE"
run "jq -c 'select(.event_type==\"alert\")' $EVE | wc -l"

echo; echo "########## 2. 방법 B: --disable-detection"
start_suri $LAB/suricata.yaml "--disable-detection"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:8080/?mode=nodetect' -H 'Host: shop.test'"
run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/' -H 'Host: shop.test'"
sleep 8
run "jq -c 'select(.dest_port==8080 or .dest_port==8443) | {event_type, dest_port, url:.http.url, ja3:.tls.ja3.hash}' $EVE"

echo; echo "########## 3. ja3/ja4-fingerprints 설정을 지우고 룰 없이"
run "diff $LAB/suricata.yaml $LAB/suricata-nofp.yaml"
start_suri $LAB/suricata-nofp.yaml "-S /dev/null"
run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:8443/' -H 'Host: shop.test'"
sleep 8
run "jq -c 'select(.event_type==\"tls\" and .dest_port==8443) | {dest_port, tls}' $EVE"
sudo pkill suricata
```

실험용 백엔드와 nginx 설정은 ModSecurity 문서 부록 A-2, A-3과 같음

### B-3. 공식 이미지 실행 출력 (`run-image-suricata.sh`, 가공 없음)

첫 시도 (설정 파일 `:ro` 마운트, 실패):
````
########## 1. 방법 A: 룰 없이 (-S /dev/null), JA3/JA4 설정 yes

$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suricata-xetra.yaml:/etc/suricata/xetra.yaml:ro -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f -S /dev/null -k none
e26ebb33d015e3e841a7e9392d0c806298785e515f0db116d116e1cd5e55dc6a

$ sudo docker logs xetra-suri
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
chown: changing ownership of '/etc/suricata/xetra.yaml': Read-only file system

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)' -H 'X-Forwarded-For: 198.51.100.23'
500

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
500

$ python3 -I -c "import ssl,urllib.request;ctx=ssl._create_unverified_context();print(urllib.request.urlopen('https://127.0.0.1:18443/',context=ctx).status)"
200

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000)' /home/claude/imgtest/slogs/eve.json
jq: error: Could not open file /home/claude/imgtest/slogs/eve.json: No such file or directory

$ jq -r 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | .event_type' /home/claude/imgtest/slogs/eve.json | sort | uniq -c
jq: error: Could not open file /home/claude/imgtest/slogs/eve.json: No such file or directory

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="http") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' /home/claude/imgtest/slogs/eve.json
jq: error: Could not open file /home/claude/imgtest/slogs/eve.json: No such file or directory

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="tls") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' /home/claude/imgtest/slogs/eve.json
jq: error: Could not open file /home/claude/imgtest/slogs/eve.json: No such file or directory

$ jq -c 'select(.event_type=="alert")' /home/claude/imgtest/slogs/eve.json | wc -l
jq: error: Could not open file /home/claude/imgtest/slogs/eve.json: No such file or directory
0

########## 2. 방법 B: --disable-detection

$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suricata-xetra.yaml:/etc/suricata/xetra.yaml:ro -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f --disable-detection -k none
````

수정 후 전체:
````
########## 0. 환경

$ date
Wed Nov 25 15:04:50 KST 2026

$ sudo docker run --rm --entrypoint suricata jasonish/suricata:8.0 --build-info | grep -E '^This is|Features'
This is Suricata version 8.0.8 RELEASE
Features: NFQ PCAP_SET_BUFF AF_PACKET HAVE_PACKET_FANOUT LIBCAP_NG LIBNET1.1 HAVE_HTP_URI_NORMALIZE_HOOK PCRE_JIT HAVE_NSS HTTP2_DECOMPRESSION HAVE_LUA HAVE_JA3 HAVE_JA4 HAVE_LIBJANSSON TLS TLS_C11 MAGIC RUST POPCNT64 

$ sudo docker network inspect -f '{{.Name}} {{.Id}}' xetra-net
xetra-net 21fc1d2a781fd98ef7ffa6fbecb32db92c443cb99f783de4407cf4fcaedacb67

$ ip -br link show br-21fc1d2a781f
br-21fc1d2a781f  UP             a6:e6:5d:aa:1b:5d <BROADCAST,MULTICAST,UP,LOWER_UP> 

$ cat /home/claude/imgtest/suricata-xetra.yaml
%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "any"
    EXTERNAL_NET: "any"
default-log-dir: /var/log/suricata

app-layer:
  protocols:
    http:
      enabled: yes
    tls:
      enabled: yes
      detection-ports:
        dp: 443, 8443
      ja3-fingerprints: yes
      ja4-fingerprints: yes

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      xff:
        enabled: yes
        mode: extra-data
        deployment: reverse
        header: X-Forwarded-For
      types:
        - http:
            extended: yes
        - tls:
            extended: yes

af-packet:
  - interface: default
    cluster-id: 99
    cluster-type: cluster_flow

logging:
  default-log-level: notice
  outputs:
    - console:
        enabled: yes

########## 1. 방법 A: 룰 없이 (-S /dev/null), JA3/JA4 설정 yes

$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suri-etc:/etc/suricata -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f -S /dev/null -k none
8cb4e9b5017edaa9d21ddfca3f70d3693f846139ff89f62e585e073fe35d5dc5

$ sudo docker logs xetra-suri
Creating /etc/suricata/classification.config.
Creating /etc/suricata/reference.config.
Creating /etc/suricata/suricata.yaml.
Creating /etc/suricata/threshold.config.
Creating /etc/suricata/update.yaml.
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
i: suricata: This is Suricata version 8.0.8 RELEASE running in SYSTEM mode
i: pgsql: Protocol detector and parser enabled by default for PGSQL.
i: stream-tcp: stream.reassembly.depth set to unlimited by default
W: counters: stats are enabled but no loggers are active
i: threads: Threads created -> W: 2 FM: 1 FR: 1   Engine started.

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)' -H 'X-Forwarded-For: 198.51.100.23'
500

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'
500

$ python3 -I -c "import ssl,urllib.request;ctx=ssl._create_unverified_context();print(urllib.request.urlopen('https://127.0.0.1:18443/',context=ctx).status)"
200

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000)' /home/claude/imgtest/slogs/eve.json
{"timestamp":"2026-11-25T06:05:06.215286+0000","flow_id":594907858116914,"in_iface":"br-21fc1d2a781f","event_type":"http","src_ip":"172.18.0.3","src_port":41730,"dest_ip":"172.18.0.2","dest_port":3000,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":500,"length":952},"xff":"172.18.0.1"}
{"timestamp":"2026-11-25T06:05:06.217544+0000","flow_id":585129807620209,"in_iface":"br-21fc1d2a781f","event_type":"http","src_ip":"172.18.0.1","src_port":58482,"dest_ip":"172.18.0.3","dest_port":8080,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":500,"length":1051},"xff":"198.51.100.23"}
{"timestamp":"2026-11-25T06:05:06.227884+0000","flow_id":681617493174231,"in_iface":"br-21fc1d2a781f","event_type":"tls","src_ip":"172.18.0.1","src_port":57396,"dest_ip":"172.18.0.3","dest_port":8443,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"78f0dc5ac5b19daf131a133cfdee9691","string":"771,4866-4867-4865-49196-49200-159-52393-52392-52394-49195-49199-158-49188-49192-107-49187-49191-103-49162-49172-57-49161-49171-51-157-156-61-60-53-47-255,11-10-16-22-23-49-13-43-45-51-21,29-23-30-25-24-256-257-258-259-260,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"},"ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6","client_alpns":["h2","http/1.1"]}}
{"timestamp":"2026-11-25T06:05:06.239890+0000","flow_id":706130158981097,"in_iface":"br-21fc1d2a781f","event_type":"http","src_ip":"172.18.0.3","src_port":41732,"dest_ip":"172.18.0.2","dest_port":3000,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"shop.test","url":"/rest/products/search?q=1%27%20OR%201=1--","http_user_agent":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":500,"length":952},"xff":"172.18.0.1"}
{"timestamp":"2026-11-25T06:05:06.291898+0000","flow_id":677557054255070,"in_iface":"br-21fc1d2a781f","event_type":"tls","src_ip":"172.18.0.1","src_port":57408,"dest_ip":"172.18.0.3","dest_port":8443,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tls":{"version":"TLS 1.3","ja3":{"hash":"dbb158bbf02cb040164d288c9b1d8492","string":"771,4866-4867-4865-49196-49200-49195-49199-52393-52392-49188-49192-49187-49191-159-158-107-103,65281-11-10-35-22-23-13-43-45-51,4588-29-23-30-24-25-256-257,0-1-2"},"ja3s":{"hash":"15af977ce25de452b96affa2addb1036","string":"771,4866,43-51"},"ja4":"t13i171000_ab0a1bf427ad_8e6e362c5eac"}}
{"timestamp":"2026-11-25T06:05:06.295926+0000","flow_id":698559106725369,"in_iface":"br-21fc1d2a781f","event_type":"http","src_ip":"172.18.0.3","src_port":41746,"dest_ip":"172.18.0.2","dest_port":3000,"proto":"TCP","ip_v":4,"pkt_src":"wire/pcap","tx_id":0,"http":{"hostname":"127.0.0.1","url":"/","http_user_agent":"Python-urllib/3.13","xff":"172.18.0.1","http_content_type":"text/html","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":9831},"xff":"172.18.0.1"}

$ jq -r 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | .event_type' /home/claude/imgtest/slogs/eve.json | sort | uniq -c
      4 http
      2 tls

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="http") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' /home/claude/imgtest/slogs/eve.json
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1"}
{"dest_port":8080,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"198.51.100.23"}
{"dest_port":3000,"url":"/rest/products/search?q=1%27%20OR%201=1--","ua":"sqlmap/1.8#stable (https://sqlmap.org)","xff":"172.18.0.1"}
{"dest_port":3000,"url":"/","ua":"Python-urllib/3.13","xff":"172.18.0.1"}

$ jq -c 'select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000) | select(.event_type=="tls") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' /home/claude/imgtest/slogs/eve.json
{"dest_port":8443,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6"}
{"dest_port":8443,"ja3":"dbb158bbf02cb040164d288c9b1d8492","ja4":"t13i171000_ab0a1bf427ad_8e6e362c5eac"}

$ jq -c 'select(.event_type=="alert")' /home/claude/imgtest/slogs/eve.json | wc -l
0

########## 2. 방법 B: --disable-detection

$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suri-etc:/etc/suricata -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f --disable-detection -k none
224f18d0b04b1b4f40fc6dd07456d4093d2fb130de37c656c5af9b95bdc9f26a

$ sudo docker logs xetra-suri
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
i: suricata: This is Suricata version 8.0.8 RELEASE running in SYSTEM mode
i: pgsql: Protocol detector and parser enabled by default for PGSQL.
i: stream-tcp: stream.reassembly.depth set to unlimited by default
W: counters: stats are enabled but no loggers are active
i: threads: Threads created -> W: 2 FM: 1 FR: 1   Engine started.

$ curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/?mode=nodetect' -H 'Host: shop.test'
200

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/' -H 'Host: shop.test'
200

$ jq -c 'select(.dest_port==8080 or .dest_port==8443) | {event_type, dest_port, url:.http.url, ja3:.tls.ja3.hash, ja4:.tls.ja4}' /home/claude/imgtest/slogs/eve.json
{"event_type":"http","dest_port":8080,"url":"/?mode=nodetect","ja3":null,"ja4":null}
{"event_type":"tls","dest_port":8443,"url":null,"ja3":"78f0dc5ac5b19daf131a133cfdee9691","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6"}

########## 3. ja3/ja4-fingerprints 설정을 지우고 룰 없이

$ diff /home/claude/imgtest/suricata-xetra.yaml /home/claude/imgtest/suricata-nofp.yaml
17,18d16
<       ja3-fingerprints: yes
<       ja4-fingerprints: yes

$ sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice   -v /home/claude/imgtest/suri-etc:/etc/suricata -v /home/claude/imgtest/slogs:/var/log/suricata   jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i br-21fc1d2a781f -S /dev/null -k none
09ac10e8adaa89364f910d09292a6a59edf199f955156804ca9dad41d0989f6d

$ sudo docker logs xetra-suri
Checking for capability sys_nice: yes
Checking for capability net_admin: yes
i: suricata: This is Suricata version 8.0.8 RELEASE running in SYSTEM mode
i: pgsql: Protocol detector and parser enabled by default for PGSQL.
i: stream-tcp: stream.reassembly.depth set to unlimited by default
W: counters: stats are enabled but no loggers are active
i: threads: Threads created -> W: 2 FM: 1 FR: 1   Engine started.

$ curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/' -H 'Host: shop.test'
200

$ jq -c 'select(.event_type=="tls" and .dest_port==8443) | {dest_port, tls}' /home/claude/imgtest/slogs/eve.json
{"dest_port":8443,"tls":{"version":"TLS 1.3","ja4":"t13i3111h2_e8f1e7e78f70_b26ce05bbdd6","client_alpns":["h2","http/1.1"]}}
````

`run-image-suricata.sh` (수정 후)
```bash
#!/bin/bash
# 공식 이미지 jasonish/suricata:8.0 확인. Docker 브리지(xetra-net)를 감시한다.
# 출력은 가공 없이 남긴다. eve.json은 실험 포트(8080, 8443, 3000)만 jq로 고른다.
D=/home/claude/imgtest
EVE=$D/slogs/eve.json
PORTS='select(.dest_port==8080 or .dest_port==8443 or .dest_port==3000)'
run() { echo; echo "\$ $*"; eval "$@" 2>&1; }
NETID=$(sudo docker network inspect -f '{{.Id}}' xetra-net | cut -c1-12)
IFACE=br-$NETID

start_suri() {  # $1 = 설정 파일, $2 = 추가 옵션
  sudo docker rm -f xetra-suri >/dev/null 2>&1; sudo rm -f $D/slogs/*
  sudo cp $D/$1 $D/suri-etc/xetra.yaml
  run "sudo docker run -d --name xetra-suri --net=host --cap-add=net_admin --cap-add=net_raw --cap-add=sys_nice \
  -v $D/suri-etc:/etc/suricata -v $D/slogs:/var/log/suricata \
  jasonish/suricata:8.0 -c /etc/suricata/xetra.yaml -i $IFACE $2"
  sleep 15
  run "sudo docker logs xetra-suri"
}
traffic() {
  run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)' -H 'X-Forwarded-For: 198.51.100.23'"
  run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/rest/products/search?q=1%27%20OR%201=1--' -H 'Host: shop.test' -A 'sqlmap/1.8#stable (https://sqlmap.org)'"
  run "python3 -I -c \"import ssl,urllib.request;ctx=ssl._create_unverified_context();print(urllib.request.urlopen('https://127.0.0.1:18443/',context=ctx).status)\""
  sleep 8
}

echo "########## 0. 환경"
run "date"
run "sudo docker run --rm --entrypoint suricata jasonish/suricata:8.0 --build-info | grep -E '^This is|Features'"
run "sudo docker network inspect -f '{{.Name}} {{.Id}}' xetra-net"
run "ip -br link show $IFACE"
run "cat $D/suricata-xetra.yaml"

echo; echo "########## 1. 방법 A: 룰 없이 (-S /dev/null), JA3/JA4 설정 yes"
start_suri suricata-xetra.yaml "-S /dev/null -k none"
traffic
run "jq -c '$PORTS' $EVE"
run "jq -r '$PORTS | .event_type' $EVE | sort | uniq -c"
run "jq -c '$PORTS | select(.event_type==\"http\") | {dest_port, url:.http.url, ua:.http.http_user_agent, xff:.xff}' $EVE"
run "jq -c '$PORTS | select(.event_type==\"tls\") | {dest_port, ja3:.tls.ja3.hash, ja4:.tls.ja4}' $EVE"
run "jq -c 'select(.event_type==\"alert\")' $EVE | wc -l"

echo; echo "########## 2. 방법 B: --disable-detection"
start_suri suricata-xetra.yaml "--disable-detection -k none"
run "curl -s -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18080/?mode=nodetect' -H 'Host: shop.test'"
run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/' -H 'Host: shop.test'"
sleep 8
run "jq -c 'select(.dest_port==8080 or .dest_port==8443) | {event_type, dest_port, url:.http.url, ja3:.tls.ja3.hash, ja4:.tls.ja4}' $EVE"

echo; echo "########## 3. ja3/ja4-fingerprints 설정을 지우고 룰 없이"
run "diff $D/suricata-xetra.yaml $D/suricata-nofp.yaml"
start_suri suricata-nofp.yaml "-S /dev/null -k none"
run "curl -sk -o /dev/null -w '%{http_code}\n' 'https://127.0.0.1:18443/' -H 'Host: shop.test'"
sleep 8
run "jq -c 'select(.event_type==\"tls\" and .dest_port==8443) | {dest_port, tls}' $EVE"
sudo docker rm -f xetra-suri >/dev/null 2>&1
```
