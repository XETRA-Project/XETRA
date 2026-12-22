-- XETRA DB 스키마
-- 테이블: logs, detections, incidents, incident_history, cursors, decoy_hits, decoy_changes, decoy_pending, users, user_sessions
-- 칸 이름은 docs/필드_이름표.md 와 같음 (로그·룰·DB가 같은 이름)
-- baseline(행동 프로필 기준값)은 나중에 추가
-- 시간은 모두 timestamptz, 화면에는 Asia/Seoul로 표시
-- DB를 처음 만들 때 적용되고, 그 뒤로는 워커가 시작할 때마다 다시 적용함 (worker/db.py apply_schema)
--   그래서 모든 문은 IF NOT EXISTS 로. 기존 표·데이터를 지우거나 바꾸는 문(DROP, ALTER, DELETE 등)은 넣지 않음

SET TIME ZONE 'Asia/Seoul';

-- 1. logs: 요청 한 줄 (nginx, Suricata). ModSecurity 판단 결과는 여기 넣지 않고 detections로.
CREATE TABLE IF NOT EXISTS logs (
    id              bigserial PRIMARY KEY,
    time            timestamptz NOT NULL,          -- 요청 시각 (밀리초까지)
    source          text NOT NULL CHECK (source IN ('web', 'suricata')),
    ip              inet,                          -- 요청한 사람 IP (CLIENT_IP_FIELD 설정으로 고름)
    method          text,                          -- 요청 방식 (GET, POST …)
    path            text,                          -- 요청 주소 (? 앞). URL 인코딩을 풀지 않음
    query           text,                          -- 주소 뒤 ? 부분. 없으면 NULL
    status          integer,                       -- 응답 코드
    user_agent      text,                          -- 브라우저·도구 이름
    referer         text,                          -- 어느 페이지에서 왔는지
    host            text,                          -- 접속한 도메인
    response_size   bigint,                        -- 응답 크기(바이트)
    response_time   double precision,              -- 응답까지 걸린 시간(초)
    forwarded_ip    text,                          -- 거쳐 온 IP 목록 (X-Forwarded-For 원문)
    request_bytes   bigint,                        -- 요청 크기(바이트)
    token_header    text,                          -- 로그인 토큰(JWT) 앞부분만
    token_unsigned  text,                          -- '1' 서명 없는 토큰, '0' 서명 있음, NULL 토큰 없음
    body            text,                          -- POST /profile 본문만 (nginx가 고름)
    used_bait_token boolean NOT NULL DEFAULT false, -- 미끼 토큰(가짜 열쇠, 앞 글자는 설치마다 다름)을 썼는가
    decoy           boolean NOT NULL DEFAULT false, -- 뼈대 디코이 경로 요청인가
    request_id      text,                          -- nginx $request_id. 디코이 토큰으로도 씀
    testbed         text,                          -- 대상 앱 (juice-shop 등)
    run_id          text,                          -- 실험 회차 (X-Run-Id)
    ja3             text,                          -- Suricata tls
    ja4             text,                          -- Suricata tls
    raw             jsonb NOT NULL,                -- 원본 JSON 그대로
    ingested_at     timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_logs_request_id ON logs (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_logs_ip_time ON logs (ip, time);
CREATE INDEX IF NOT EXISTS ix_logs_time ON logs (time);
CREATE INDEX IF NOT EXISTS ix_logs_source ON logs (source);
-- 미끼 표시가 있는 줄 (화면 Decoys 현황, api/decoys.py). 첫 화면·robots.txt 응답도 들어감
CREATE INDEX IF NOT EXISTS ix_logs_bait ON logs (time) WHERE COALESCE(raw->>'bait_event', '') <> '' OR decoy;

-- 3. incidents: IP별 사건 (detections보다 먼저 만들어야 FK 가능)
CREATE TABLE IF NOT EXISTS incidents (
    id          bigserial PRIMARY KEY,
    ip          inet NOT NULL,
    linked_ips  inet[] NOT NULL DEFAULT '{}',      -- 디코이 토큰으로 연결된 다른 IP
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    actor       text NOT NULL CHECK (actor IN ('ai_agent', 'ai_suspect', 'automation', 'observe')),
    stage       text NOT NULL CHECK (stage IN ('recon', 'attempt', 'success_suspected')),
    severity    text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    score       integer NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 100),  -- 같은 심각도 안 정렬용
    reason      text,                              -- 판정 이유 문장
    targets     jsonb NOT NULL DEFAULT '[]',       -- 공격받은 지점 [{path, attack, status, result}]
    status      text NOT NULL DEFAULT 'new'
                CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive')),
    note        text,
    closed      boolean NOT NULL DEFAULT false,    -- 10분 동안 근거가 없으면 닫힘
    closed_at   timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now()
);
-- 한 IP에 열린 사건은 하나만
CREATE UNIQUE INDEX IF NOT EXISTS uq_incident_open_ip ON incidents (ip) WHERE closed = false;
CREATE INDEX IF NOT EXISTS ix_incidents_list ON incidents (closed, severity, last_seen DESC);

-- 2. detections: 탐지 근거 한 줄 (모든 탐지기가 같은 형식)
CREATE TABLE IF NOT EXISTS detections (
    id            bigserial PRIMARY KEY,
    log_id        bigint REFERENCES logs(id),       -- 근거가 된 요청 (상관 룰은 기준을 넘긴 마지막 요청)
    incident_id   bigint REFERENCES incidents(id),  -- 탐지는 NULL로 넣고 판정이 채움
    ip            inet NOT NULL,
    time          timestamptz NOT NULL,
    detector      text NOT NULL CHECK (detector IN ('rule', 'decoy', 'modsec', 'suricata', 'flow', 'profile')),
    rule_id       text NOT NULL,                    -- 룰 이름 (Sigma name, CRS 번호 등)
    title         text NOT NULL,                    -- 화면에 보일 이름
    grade         text NOT NULL CHECK (grade IN ('strong', 'medium', 'weak')),
    kind          text NOT NULL,                    -- docs/CONTRACTS.md의 kind 목록
    signal        text,                             -- 룰 꼬리표 (디코이 검증 / 디코이 접촉 / AI 증거 / 공격 증거 / 약한 신호 / 참고만. 예전 AI 확정은 디코이 접촉으로 읽음)
    matched       jsonb,                            -- {"field": "...", "value": "..."}
    linked_ip     inet,                             -- 디코이 토큰으로 찾은 원래 IP
    window_start  timestamptz,                      -- 상관 룰일 때만
    window_end    timestamptz,
    observed      integer,                          -- 실제 횟수
    threshold     integer,                          -- 기준값
    created_at    timestamptz NOT NULL DEFAULT now()
);
-- 같은 근거 중복 방지 (상관 룰은 구간 시작까지 포함)
CREATE UNIQUE INDEX IF NOT EXISTS uq_detection
    ON detections (rule_id, ip, COALESCE(log_id, 0), COALESCE(window_start, 'epoch'::timestamptz));
CREATE INDEX IF NOT EXISTS ix_detections_incident ON detections (incident_id);
CREATE INDEX IF NOT EXISTS ix_detections_ip_time ON detections (ip, time);
CREATE INDEX IF NOT EXISTS ix_detections_rule_ip_time ON detections (rule_id, ip, time);

-- 4. incident_history: 판정이 바뀔 때마다 한 줄. alerted_at으로 알림 중복 방지
CREATE TABLE IF NOT EXISTS incident_history (
    id             bigserial PRIMARY KEY,
    incident_id    bigint NOT NULL REFERENCES incidents(id),
    time           timestamptz NOT NULL DEFAULT now(),
    prev_actor     text, prev_stage text, prev_severity text,
    actor          text NOT NULL, stage text NOT NULL, severity text NOT NULL,
    detection_id   bigint REFERENCES detections(id),  -- 바뀌게 만든 근거
    reason         text,
    alerted_at     timestamptz                       -- 디스코드로 보낸 시각. NULL이면 안 보냄
);
CREATE INDEX IF NOT EXISTS ix_history_incident ON incident_history (incident_id, time);

-- 5. cursors: 각 단계가 어디까지 처리했는지
--   수집기: name = 'collect:<파일 경로>', inode, offset
--   탐지:   name = 'detect', last_id = 마지막으로 본 logs.id
--   판정:   name = 'judge',  last_id = 마지막으로 본 detections.id
CREATE TABLE IF NOT EXISTS cursors (
    name        text PRIMARY KEY,
    last_id     bigint,
    inode       bigint,
    "offset"    bigint,
    updated_at  timestamptz NOT NULL DEFAULT now()
);

-- 6. decoy_hits: 미끼 주소 장부. 근거를 10분에 1건만 쓰는 미끼 경로 룰(xetra.dedupe)이
--    그 근거 밑에 두드린 미끼 주소를 경로마다 한 줄씩 남김 (사건 화면이 미끼 경로를 전부 보여 줄 수 있게)
--    탐지가 씀. 판정은 읽지 않음 (판정은 detections만). 기존 DB에는 워커가 시작할 때 생김
CREATE TABLE IF NOT EXISTS decoy_hits (
    detection_id  bigint NOT NULL REFERENCES detections(id),  -- 10분에 1건 남긴 그 근거
    path          text NOT NULL,                              -- 두드린 미끼 주소 (logs.path 그대로)
    hits          integer NOT NULL DEFAULT 1,                 -- 그 근거 밑에서 이 주소를 두드린 횟수
    first_seen    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    PRIMARY KEY (detection_id, path)
);

-- 7. decoy_changes: 화면(Decoys)에서 미끼 설정을 바꾼 기록. API만 쓰고 읽음 (워커·판정은 읽지 않음)
--    미끼 이름은 설치마다의 비밀이라 남기지 않고, 켜짐·꺼짐과 이름을 다시 뽑았는지만 남김 (docs/DASHBOARD.md 5-3절)
CREATE TABLE IF NOT EXISTS decoy_changes (
    id          bigserial PRIMARY KEY,
    changed_at  timestamptz NOT NULL DEFAULT now(),
    client      text NOT NULL DEFAULT '',         -- 바꾼 사람 아이디 (2026-12-17 로그인부터. 그 전 기록은 X-Forwarded-For 첫 값이나 접속 주소)
    on_before   jsonb NOT NULL,                   -- {"robots": true, "note": true, ...} 바꾸기 전
    on_after    jsonb NOT NULL,                   -- 바꾸려던 값
    renamed     boolean NOT NULL DEFAULT false,   -- 미끼 이름을 다시 뽑았나
    ok          boolean NOT NULL,                 -- 적용됐나 (false면 점검에서 멈췄거나 nginx가 거부해 되돌림)
    message     text NOT NULL DEFAULT ''          -- 실패 이유나 점검 경고
);

-- 8. decoy_pending: 아직 끝나지 않은 미끼 설정 변경 (decoy_changes 한 줄과 짝). 적용하기 전에 만들고 결과를 적으면 지움
--    남아 있으면 적용 중에 멈췄거나 결과를 적지 못한 것 → API가 bait.json의 change_key와 견주어 결과를 채움 (docs/DASHBOARD.md 5-3절)
CREATE TABLE IF NOT EXISTS decoy_pending (
    change_id   bigint PRIMARY KEY REFERENCES decoy_changes(id),
    change_key  text NOT NULL                     -- 그 변경의 번호. 적용할 때 bait.json에도 적음
);

-- 9. users: 대시보드 로그인 계정 (docs/DASHBOARD.md 5-4절). API만 쓰고 읽음 (워커·판정은 읽지 않음)
--    관리자(admin)는 서버 명령(api/users_cli.py)으로만, 일반 사용자(user)는 관리자가 화면에서 만듦
--    권한 셋은 일반 사용자마다 따로 켜고 끔. 관리자는 권한 칸과 상관없이 모두 할 수 있음
CREATE TABLE IF NOT EXISTS users (
    id                    bigserial PRIMARY KEY,
    username              text NOT NULL,                 -- 아이디 (영어 소문자·숫자·._-, 3~32자). 바꾸지 않음
    display_name          text NOT NULL DEFAULT '',      -- 화면에 보일 이름
    role                  text NOT NULL CHECK (role IN ('admin', 'user')),
    can_view_users        boolean NOT NULL DEFAULT false, -- 사용자 목록 보기 (Users 화면, 보기만)
    can_edit_decoys       boolean NOT NULL DEFAULT false, -- 디코이 설정 탭 보기·적용
    can_edit_incidents    boolean NOT NULL DEFAULT false, -- 사건 상태·메모 바꾸기
    password_hash         text NOT NULL,                 -- scrypt$N$r$p$소금$해시 (비밀번호 원문은 남기지 않음)
    must_change_password  boolean NOT NULL DEFAULT true,  -- 임시 비밀번호로 로그인한 뒤 바꿔야 함
    disabled              boolean NOT NULL DEFAULT false, -- 사용 중지 (로그인 못 함)
    failed_logins         integer NOT NULL DEFAULT 0,     -- 연달아 틀린 횟수 (맞으면 0)
    locked_until          timestamptz,                    -- 이 시각까지 로그인 막음 (5번 틀리면 5분)
    last_login_at         timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now(),
    updated_at            timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_users_username ON users (lower(username));

-- 10. user_sessions: 로그인 한 건. 브라우저 쿠키(xetra_session) 값의 SHA-256만 남김 (DB가 새어도 쿠키로 못 씀)
--     사용자를 지울 때는 API가 이 줄들을 먼저 지움
CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash  text PRIMARY KEY,
    user_id     bigint NOT NULL REFERENCES users(id),
    created_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL                   -- 로그인 12시간 뒤
);
CREATE INDEX IF NOT EXISTS ix_user_sessions_user ON user_sessions (user_id);
