WITH hits AS (
  SELECT *
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", '\d:\d\d(:\d\d(\.\d+)?)?([zZ]|[+-]\d\d(:?\d\d)?)$') THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS t,
      "IpAddress" AS k1,
      "TargetUserName" AS v
    FROM "events"
    WHERE (
      coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE)
      AND coalesce("EventID" ILIKE '4625' ESCAPE '\', FALSE)
      AND NOT (coalesce("TargetUserName" ILIKE '%$' ESCAPE '\', FALSE))
    )
  )
  WHERE t BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999' AND k1 IS NOT NULL
),
windows AS (
  SELECT *, n >= 10 AS holds
  FROM (
    SELECT *,
      count(DISTINCT v) OVER w AS n,
      min(t) OVER w AS first_t
    FROM (SELECT *, to_seconds(600) AS span FROM hits)
    WINDOW w AS (PARTITION BY k1 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
runs AS (
  SELECT *, sum(opens) OVER (PARTITION BY k1 ORDER BY t RANGE UNBOUNDED PRECEDING) AS run
  FROM (
    SELECT *, CASE WHEN lag(t) OVER (PARTITION BY k1 ORDER BY t) >= cover_t THEN 0 ELSE 1 END AS opens
    FROM (
      SELECT *, min(first_t) FILTER (WHERE holds) OVER (PARTITION BY k1 ORDER BY t RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS cover_t
      FROM windows
    )
    WHERE cover_t <= t
  )
)
SELECT
  min(t) AS window_start,
  max(t) AS window_end,
  k1 AS "IpAddress",
  max(n) FILTER (WHERE holds) AS value,
  count(*) AS event_count
FROM runs
GROUP BY k1, run
ORDER BY 1, 3;
-- placeholders:
WITH hits AS (
  SELECT *
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", ?) THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS t,
      "IpAddress" AS k1,
      "TargetUserName" AS v
    FROM "events"
    WHERE (
      coalesce("Channel" ILIKE ? ESCAPE '\', FALSE)
      AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
      AND NOT (coalesce("TargetUserName" ILIKE ? ESCAPE '\', FALSE))
    )
  )
  WHERE t BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999' AND k1 IS NOT NULL
),
windows AS (
  SELECT *, n >= ? AS holds
  FROM (
    SELECT *,
      count(DISTINCT v) OVER w AS n,
      min(t) OVER w AS first_t
    FROM (SELECT *, to_seconds(?) AS span FROM hits)
    WINDOW w AS (PARTITION BY k1 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
runs AS (
  SELECT *, sum(opens) OVER (PARTITION BY k1 ORDER BY t RANGE UNBOUNDED PRECEDING) AS run
  FROM (
    SELECT *, CASE WHEN lag(t) OVER (PARTITION BY k1 ORDER BY t) >= cover_t THEN 0 ELSE 1 END AS opens
    FROM (
      SELECT *, min(first_t) FILTER (WHERE holds) OVER (PARTITION BY k1 ORDER BY t RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS cover_t
      FROM windows
    )
    WHERE cover_t <= t
  )
)
SELECT
  min(t) AS window_start,
  max(t) AS window_end,
  k1 AS "IpAddress",
  max(n) FILTER (WHERE holds) AS value,
  count(*) AS event_count
FROM runs
GROUP BY k1, run
ORDER BY 1, 3;
-- params: ['\\d:\\d\\d(:\\d\\d(\\.\\d+)?)?([zZ]|[+-]\\d\\d(:?\\d\\d)?)$', 'Security', '4625', '%$', 10, 600]
