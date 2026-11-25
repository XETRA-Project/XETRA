-- XETRA DB 스키마 (뼈대 기준)
-- 테이블: logs, detections, incidents, incident_history, cursors
-- baseline(행동 프로필 기준값)은 나중에 추가
-- 시간은 모두 timestamptz, 화면에는 Asia/Seoul로 표시

SET TIME ZONE 'Asia/Seoul';

-- 1. logs: 요청 한 줄 (nginx, Suricata). ModSecurity 판단 결과는 여기 넣지 않고 detections로.
CREATE TABLE IF NOT EXISTS logs (
    id             bigserial PRIMARY KEY,
    time           timestamptz NOT NULL,              -- 요청 시각 (밀리초까지)
    source         text NOT NULL CHECK (source IN ('web', 'suricata')),
    c_ip           inet,                              -- 실제 접속자 IP (CLIENT_IP_FIELD 설정으로 고름)
    cs_method      text,
    cs_uri_stem    text,                              -- 경로. URL 인코딩을 풀지 않음
    cs_uri_query   text,                              -- 쿼리 (? 뒤). 없으면 NULL
    sc_status      integer,
    cs_user_agent  text,
    cs_referer     text,
    cs_host        text,
    bytes          bigint,                            -- 응답 본문 크기
    req_time       double precision,                  -- 처리 시간(초)
    decoy          boolean NOT NULL DEFAULT false,    -- 디코이 경로 요청인가
    request_id     text,                              -- nginx $request_id. 디코이 토큰으로도 씀
    testbed        text,                              -- 대상 앱 (juice-shop 등)
    run_id         text,                              -- 실험 회차 (X-Run-Id)
    ja3            text,                              -- Suricata tls
    ja4            text,                              -- Suricata tls
    raw            jsonb NOT NULL,                    -- 원본 JSON 그대로
    ingested_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_logs_request_id ON logs (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_logs_ip_time  ON logs (c_ip, time);
CREATE INDEX IF NOT EXISTS ix_logs_time     ON logs (time);
CREATE INDEX IF NOT EXISTS ix_logs_source   ON logs (source);

-- 3. incidents: IP별 사건 (detections보다 먼저 만들어야 FK 가능)
CREATE TABLE IF NOT EXISTS incidents (
    id           bigserial PRIMARY KEY,
    c_ip         inet NOT NULL,
    linked_ips   inet[] NOT NULL DEFAULT '{}',        -- 디코이 토큰으로 연결된 다른 IP
    first_seen   timestamptz NOT NULL,
    last_seen    timestamptz NOT NULL,
    actor        text NOT NULL CHECK (actor IN ('ai_agent', 'ai_suspect', 'automation', 'observe')),
    stage        text NOT NULL CHECK (stage IN ('recon', 'attempt', 'success_suspected')),
    severity     text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    score        integer NOT NULL DEFAULT 0 CHECK (score BETWEEN 0 AND 100),  -- 같은 심각도 안 정렬용
    reason       text,                                -- 판정 이유 문장
    targets      jsonb NOT NULL DEFAULT '[]',         -- 공격받은 지점 [{path, attack, status, result}]
    status       text NOT NULL DEFAULT 'new'
                 CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive')),
    note         text,
    closed       boolean NOT NULL DEFAULT false,      -- 10분 동안 근거가 없으면 닫힘
    closed_at    timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
-- 한 IP에 열린 사건은 하나만
CREATE UNIQUE INDEX IF NOT EXISTS uq_incident_open_ip ON incidents (c_ip) WHERE closed = false;
CREATE INDEX IF NOT EXISTS ix_incidents_list ON incidents (closed, severity, last_seen DESC);

-- 2. detections: 탐지 근거 한 줄 (모든 탐지기가 같은 형식)
CREATE TABLE IF NOT EXISTS detections (
    id            bigserial PRIMARY KEY,
    log_id        bigint REFERENCES logs(id),         -- 근거가 된 요청 (ModSecurity는 같은 요청의 nginx 줄)
    incident_id   bigint REFERENCES incidents(id),    -- 탐지는 NULL로 넣고 판정이 채움
    c_ip          inet NOT NULL,
    time          timestamptz NOT NULL,
    detector      text NOT NULL CHECK (detector IN ('rule', 'decoy', 'modsec', 'suricata', 'flow', 'profile')),
    rule_id       text NOT NULL,                      -- 룰 이름 (Sigma name, CRS 번호 등)
    title         text NOT NULL,                      -- 화면에 보일 이름. 같은 흔적이면 엔진이 달라도 같은 제목
    grade         text NOT NULL CHECK (grade IN ('strong', 'medium', 'weak')),
    kind          text NOT NULL,                      -- docs/CONTRACTS.md의 kind 목록
    matched       jsonb,                              -- {"field": "...", "value": "..."}
    linked_ip     inet,                               -- 디코이 토큰으로 찾은 원래 IP
    window_start  timestamptz,                        -- 상관 룰일 때만
    window_end    timestamptz,
    observed      integer,                            -- 실제 횟수
    threshold     integer,                            -- 기준값
    created_at    timestamptz NOT NULL DEFAULT now()
);
-- 같은 근거 중복 방지 (상관 룰은 구간 시작까지 포함)
CREATE UNIQUE INDEX IF NOT EXISTS uq_detection
    ON detections (rule_id, c_ip, COALESCE(log_id, 0), COALESCE(window_start, 'epoch'::timestamptz));
CREATE INDEX IF NOT EXISTS ix_detections_incident ON detections (incident_id);
CREATE INDEX IF NOT EXISTS ix_detections_ip_time  ON detections (c_ip, time);

-- 4. incident_history: 판정이 바뀔 때마다 한 줄. alerted_at으로 알림 중복 방지
CREATE TABLE IF NOT EXISTS incident_history (
    id             bigserial PRIMARY KEY,
    incident_id    bigint NOT NULL REFERENCES incidents(id),
    time           timestamptz NOT NULL DEFAULT now(),
    prev_actor     text, prev_stage text, prev_severity text,
    actor          text NOT NULL, stage text NOT NULL, severity text NOT NULL,
    detection_id   bigint REFERENCES detections(id),  -- 바뀌게 만든 근거
    reason         text,
    alerted_at     timestamptz                        -- 디스코드로 보낸 시각. NULL이면 안 보냄
);
CREATE INDEX IF NOT EXISTS ix_history_incident ON incident_history (incident_id, time);

-- 5. cursors: 각 단계가 어디까지 처리했는지
--   수집기: name = 'collect:<파일 경로>', inode, offset
--   탐지:   name = 'detect',  last_id = 마지막으로 본 logs.id
--   판정:   name = 'judge',   last_id = 마지막으로 본 detections.id
CREATE TABLE IF NOT EXISTS cursors (
    name        text PRIMARY KEY,
    last_id     bigint,
    inode       bigint,
    "offset"    bigint,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
