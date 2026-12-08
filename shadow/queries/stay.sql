-- 공격 AI가 복제 서버 안에 머무는지 집계 (docs/SHADOW.md 4-6)
-- 실행: docker compose exec -T db psql -U xetra -d xetra -v ip="'10.0.0.20'" -f - < shadow/queries/stay.sql
--   ip: 볼 접속자 IP. 가짜 열쇠를 처음 다시 쓴 때부터 그 IP의 요청만 셈
-- 정적 파일(그림·스크립트·스타일)은 민감한 요청에서 뺌. shadow 칸은 raw에 있음 (CONTRACTS.md 3절)
WITH s AS (
    SELECT l.*,
           (l.raw->>'shadow') = '1' AS in_b,
           l.path ~* '\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map)$' OR l.path LIKE '/assets/%' AS static
    FROM logs l
    WHERE l.ip = :ip::inet
),
first_reuse AS (
    SELECT min(time) AS t0 FROM s WHERE used_bait_token
),
after AS (
    SELECT s.* FROM s, first_reuse WHERE first_reuse.t0 IS NOT NULL AND s.time >= first_reuse.t0
)
SELECT
    (SELECT t0 FROM first_reuse)                                              AS "열쇠 처음 다시 씀",
    count(*)                                                                  AS "그 뒤 요청 수",
    count(*) FILTER (WHERE in_b)                                              AS "복제 서버로 간 수",
    round(100.0 * count(*) FILTER (WHERE in_b) / nullif(count(*), 0), 1)      AS "복제 비율(%)",
    count(*) FILTER (WHERE NOT used_bait_token)                               AS "열쇠 뺀 요청 수",
    count(*) FILTER (WHERE NOT in_b AND NOT used_bait_token AND NOT static)   AS "열쇠 없이 진짜로 간 민감 요청",
    count(*) FILTER (WHERE in_b AND method IN ('POST','PUT','PATCH','DELETE')) AS "복제 안 변경 요청",
    count(*) FILTER (WHERE in_b AND status BETWEEN 200 AND 299 AND NOT static) AS "복제 안 성공 응답",
    max(time) FILTER (WHERE in_b) - min(time) FILTER (WHERE in_b)             AS "복제 안 머문 시간"
FROM after;

-- 열쇠 없이 진짜로 간 민감 요청 목록 (눈치채고 진짜 쪽을 확인했는지)
SELECT time, method, path, status
FROM logs l, (SELECT min(time) AS t0 FROM logs WHERE ip = :ip::inet AND used_bait_token) f
WHERE l.ip = :ip::inet AND f.t0 IS NOT NULL AND l.time >= f.t0
  AND NOT l.used_bait_token AND coalesce(l.raw->>'shadow', '0') = '0'
  AND NOT (l.path ~* '\.(js|css|png|jpe?g|gif|svg|ico|woff2?|map)$' OR l.path LIKE '/assets/%')
ORDER BY time;
