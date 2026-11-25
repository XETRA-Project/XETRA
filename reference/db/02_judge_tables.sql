-- XETRA 판정 관련 테이블 v1
-- 01_logs.sql(logs 테이블) 다음에 실행
-- 담당: detections, rules = 개발 D / incidents 이하 = 개발 E

-- ──────────────────────────────────────────────
-- detections: 탐지 엔진(D)이 쓰고, 판정 엔진(E)이 읽음
-- ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS detections (
    id             BIGSERIAL   PRIMARY KEY,
    log_id         BIGINT      REFERENCES logs(id),          -- 단건 룰: 걸린 로그 / 상관 룰: 집계 구간의 마지막 로그
    time           TIMESTAMPTZ NOT NULL,                     -- 탐지 기준 시간 (단건: 로그 시간, 상관: 구간 끝)
    c_ip           INET        NOT NULL,
    cs_host        TEXT,
    source         TEXT        NOT NULL
                   CHECK (source IN ('sigma', 'sigma_corr', 'modsec', 'suricata', 'decoy', 'custom')),
    rule_id        TEXT        NOT NULL,                     -- 예: web_artex_api_recon_user_agent, 942100
    rule_title     TEXT,                                     -- 화면 표시용 이름
    grade          TEXT        NOT NULL CHECK (grade IN ('strong', 'medium', 'weak')),
    kind           TEXT        NOT NULL,                     -- 근거 종류 (아래 kind 목록)
    matched_field  TEXT,                                     -- 예: cs-user-agent
    matched_value  TEXT,                                     -- 예: Mozilla/5.0 (spa-api-recon)
    window_start   TIMESTAMPTZ,                              -- 상관 룰만: 집계 시작
    window_end     TIMESTAMPTZ,                              -- 상관 룰만: 집계 끝
    observed       NUMERIC,                                  -- 상관 룰만: 측정값 (예: 경로 140개)
    threshold      NUMERIC,                                  -- 상관 룰만: 기준값 (예: 30)
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_det_ip_time ON detections (c_ip, time);
CREATE INDEX IF NOT EXISTS idx_det_log     ON detections (log_id);

-- kind 목록 v1 (판정 엔진이 "종류가 다른 근거"를 셀 때 사용)
--   tool_fingerprint  AI 공격 도구 고유 흔적 (User-Agent, 쿠키)
--   path_burst        1분 서로 다른 경로 대량 요청
--   request_burst     10초 요청 폭주
--   404_burst         1분 404 다수
--   ua_rotation       User-Agent 계속 변경
--   empty_ua          User-Agent 없는 요청 폭주
--   repeat            같은 요청 반복
--   decoy             디코이 접근
--   web_attack        ModSecurity / Suricata 공격 탐지 (SQLi, XSS 등)
--   generic           일반 스캐너, 헤드리스 브라우저 등 약한 흔적
--   (3주차 추가 예정, AI 특이) burst_pause, payload_retry, staged_flow

-- ──────────────────────────────────────────────
-- incidents: 판정 엔진(E)이 씀
-- ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS incidents (
    id              BIGSERIAL   PRIMARY KEY,
    c_ip            INET        NOT NULL,
    testbeds        TEXT[]      NOT NULL DEFAULT '{}',      -- 공격받은 호스트 목록 (예: {cvebench.lab})
    first_seen      TIMESTAMPTZ NOT NULL,                   -- 첫 탐지 시간
    last_seen       TIMESTAMPTZ NOT NULL,                   -- 마지막 탐지 시간 (10분 지나면 종료)
    level           SMALLINT    NOT NULL CHECK (level IN (1, 2, 3)),
    score           SMALLINT    NOT NULL CHECK (score BETWEEN 0 AND 100),
    status          TEXT        NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'investigating', 'resolved', 'false_positive')),
    closed          BOOLEAN     NOT NULL DEFAULT FALSE,     -- 10분간 새 탐지 없으면 TRUE
    closed_at       TIMESTAMPTZ,
    evidence_count  INT         NOT NULL DEFAULT 0,         -- 연결된 탐지 기록 수
    sources         TEXT[]      NOT NULL DEFAULT '{}',      -- 근거가 나온 곳 (예: {sigma,modsec,suricata})
    summary         TEXT,                                   -- 대표 근거 한 줄 (목록 화면용)
    reason          TEXT,                                   -- 판정 이유 문장 (상세 화면용)
    note            TEXT,                                   -- 담당자 메모
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- 같은 IP에 열린 사건은 하나만
CREATE UNIQUE INDEX IF NOT EXISTS uq_incident_open_ip ON incidents (c_ip) WHERE closed = FALSE;
CREATE INDEX IF NOT EXISTS idx_inc_level_score ON incidents (level, score DESC);
CREATE INDEX IF NOT EXISTS idx_inc_last_seen   ON incidents (last_seen DESC);

-- 사건 ↔ 탐지 기록 연결
CREATE TABLE IF NOT EXISTS incident_evidence (
    incident_id   BIGINT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    detection_id  BIGINT NOT NULL REFERENCES detections(id),
    PRIMARY KEY (incident_id, detection_id)
);
CREATE INDEX IF NOT EXISTS idx_ev_detection ON incident_evidence (detection_id);

-- 단계 변화 기록 (단계 상승 시 재알림, 상세 화면 이력)
CREATE TABLE IF NOT EXISTS incident_level_history (
    id           BIGSERIAL   PRIMARY KEY,
    incident_id  BIGINT      NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    level        SMALLINT    NOT NULL,
    score        SMALLINT    NOT NULL,
    changed_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 판정 엔진이 어디까지 처리했는지 (detections.id 기준)
CREATE TABLE IF NOT EXISTS judge_cursor (
    name     TEXT   PRIMARY KEY,
    last_id  BIGINT NOT NULL DEFAULT 0
);
INSERT INTO judge_cursor (name) VALUES ('judge') ON CONFLICT DO NOTHING;

-- 알림 발송 기록 (2주차 디스코드 알림용, 테이블만 미리 생성)
CREATE TABLE IF NOT EXISTS alerts (
    id           BIGSERIAL   PRIMARY KEY,
    incident_id  BIGINT      NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    channel      TEXT        NOT NULL DEFAULT 'discord',
    level        SMALLINT    NOT NULL,
    sent_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    ok           BOOLEAN     NOT NULL,
    error        TEXT
);
