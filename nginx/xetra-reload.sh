#!/bin/sh
# XETRA: 화면(Decoys)에서 미끼 설정을 바꾸면 nginx를 다시 읽게 하는 감시 스크립트 (docs/DECOY_SETUP.md 8절)
#   nginx 공식 이미지가 시작할 때 /docker-entrypoint.d/*.sh 를 실행하므로 거기에 붙임 (docker-compose.yml)
#   API에 docker 권한을 주지 않으려고, API는 요청 파일만 남기고 다시 읽기는 nginx 컨테이너 안에서 함
#   요청: $CTL/reload (요청 번호 한 줄)  →  결과: $CTL/result (요청 번호 / ok·testfail·reloadfail / 오류 내용)
#   testfail 이면 nginx는 다시 읽지 않아 이전 설정 그대로 돌고 있음
CTL="${XETRA_CTL_DIR:-/run/xetra-ctl}"
if [ ! -d "$CTL" ]; then
    echo "xetra-reload: $CTL 없음, 감시하지 않음"
    exit 0
fi
(
    while :; do
        if [ -f "$CTL/reload" ]; then
            id=$(head -n 1 "$CTL/reload")
            rm -f "$CTL/reload"
            if ! out=$(nginx -t 2>&1); then
                status=testfail
            elif ! out=$(nginx -s reload 2>&1); then
                status=reloadfail
            else
                status=ok
            fi
            printf '%s\n%s\n%s\n' "$id" "$status" "$out" > "$CTL/result.tmp"
            mv "$CTL/result.tmp" "$CTL/result"
            echo "xetra-reload: $id $status"
        fi
        sleep 0.5
    done
) &
echo "xetra-reload: $CTL 감시 시작"
