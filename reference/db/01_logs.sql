-- logs 테이블 v1 (로그_필드_정의서.md 기준)
CREATE TABLE IF NOT EXISTS logs (
    id            BIGSERIAL PRIMARY KEY,
    time          TIMESTAMPTZ NOT NULL,
    source        TEXT        NOT NULL CHECK (source IN ('web', 'modsec', 'suricata')),
    c_ip          INET        NOT NULL,
    cs_method     TEXT,
    cs_uri_stem   TEXT,
    cs_uri_query  TEXT,
    sc_status     INT,
    s_port        INT,
    cs_host       TEXT,
    cs_referer    TEXT,
    cs_user_agent TEXT,
    cs_cookie     TEXT,
    decoy         BOOLEAN     NOT NULL DEFAULT FALSE,
    bytes         INT,
    req_time      REAL,
    rule_id       TEXT,
    rule_msg      TEXT,
    severity      TEXT,
    testbed       TEXT,
    raw           JSONB       NOT NULL,
    ingested_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 탐지 엔진: 새 로그 가져오기, IP별 1분 집계
CREATE INDEX IF NOT EXISTS idx_logs_time      ON logs (time);
CREATE INDEX IF NOT EXISTS idx_logs_ip_time   ON logs (c_ip, time);
CREATE INDEX IF NOT EXISTS idx_logs_source    ON logs (source);
