-- 사건 API에서 쓰는 조회 쿼리 v1 (:id, :level 등은 파라미터)

-- [목록] GET /api/incidents  (필터는 값이 있을 때만 붙임)
SELECT id, c_ip, testbeds, first_seen, last_seen, level, score, status, closed,
       evidence_count, sources, summary
FROM incidents
-- WHERE level = :level AND status = :status AND :host = ANY(testbeds) AND host(c_ip) LIKE :ip || '%'
ORDER BY closed ASC, level ASC, score DESC, last_seen DESC
LIMIT 50 OFFSET 0;

-- [상세 1] 사건 기본 정보
SELECT * FROM incidents WHERE id = 1;

-- [상세 2] 판정 근거: 같은 흔적(kind + rule_title)끼리 묶음
--   Sigma와 ModSecurity가 같은 ARTEX User-Agent를 잡으면 한 줄로 합치고 sources에 둘 다 표시
--   → 탐지 엔진(D)은 같은 흔적에 같은 rule_title을 붙여야 함
SELECT d.kind, d.grade, d.rule_title,
       array_agg(DISTINCT d.rule_id) AS rule_ids,
       max(d.matched_field) AS matched_field, max(d.matched_value) AS matched_value,
       count(*) AS hits, min(d.time) AS first_time, max(d.time) AS last_time,
       array_agg(DISTINCT d.source) AS sources,
       max(d.observed) AS observed, max(d.threshold) AS threshold
FROM incident_evidence e JOIN detections d ON d.id = e.detection_id
WHERE e.incident_id = 1
GROUP BY d.kind, d.grade, d.rule_title
ORDER BY CASE d.grade WHEN 'strong' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, min(d.time);

-- [상세 3] 근거 로그: 탐지된 로그 원문 + 걸린 룰과 값 (최대 200줄)
SELECT l.id AS log_id, l.time, l.source, l.cs_method, l.cs_uri_stem, l.cs_uri_query,
       l.sc_status, l.cs_user_agent, l.decoy,
       json_agg(json_build_object('rule_id', d.rule_id, 'field', d.matched_field, 'value', d.matched_value)) AS matched
FROM incident_evidence e
JOIN detections d ON d.id = e.detection_id
JOIN logs l ON l.id = d.log_id
WHERE e.incident_id = 1
GROUP BY l.id
ORDER BY l.time
LIMIT 200;

-- [상세 4] 단계 변화 이력
SELECT level, score, changed_at FROM incident_level_history WHERE incident_id = 1 ORDER BY changed_at;

-- [상태 변경] PATCH /api/incidents/:id
-- UPDATE incidents SET status = :status, note = COALESCE(:note, note), updated_at = now() WHERE id = :id RETURNING *;
