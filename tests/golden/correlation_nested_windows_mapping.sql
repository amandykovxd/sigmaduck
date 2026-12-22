WITH matched AS MATERIALIZED (
  SELECT *
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", '\d:\d\d(:\d\d(\.\d+)?)?([zZ]|[+-]\d\d(:?\d\d)?)$') THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS t,
      (coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE '4625' ESCAPE '\', FALSE)) AS m1,
      (coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE '4624' ESCAPE '\', FALSE)) AS m2,
      "TargetUserName" AS c1,
      "Computer" AS c2
    FROM "events"
  )
  WHERE (m1 OR m2) AND t BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999'
),
numbered AS MATERIALIZED (
  SELECT row_number() OVER () AS e, * FROM matched
),
hits_1 AS MATERIALIZED (
  SELECT e, t, k1, k2, bool_or(i = 1) AS r1
  FROM (
    SELECT e, t, 1 AS i, c1 AS k1, c2 AS k2 FROM numbered WHERE m1
  )
  WHERE k1 IS NOT NULL AND k2 IS NOT NULL
  GROUP BY e, t, k1, k2
),
windows_1 AS (
  SELECT *, n >= 10 AS holds
  FROM (
    SELECT *,
      count(*) OVER w AS n,
      min(t) OVER w AS first_t
    FROM (SELECT *, to_seconds(300) AS span FROM hits_1)
    WINDOW w AS (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
fires_1 AS (
  SELECT e, t, k1, k2
  FROM windows_1
  WHERE holds
),
hits AS MATERIALIZED (
  SELECT e, t, k1, k2, bool_or(i = 1) AS r1, bool_or(i = 2) AS r2
  FROM (
    SELECT e, x.t, 1 AS i, x.k1 AS k1, x.k2 AS k2 FROM fires_1 AS x JOIN numbered USING (e)
    UNION ALL
    SELECT e, t, 2 AS i, c1 AS k1, c2 AS k2 FROM numbered WHERE m2
  )
  WHERE k1 IS NOT NULL AND k2 IS NOT NULL
  GROUP BY e, t, k1, k2
),
chain AS (
  SELECT *, s2 AS chain_t
  FROM (
    SELECT *, CASE WHEN r2 THEN max(s1) OVER (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE CURRENT ROW) END AS s2
    FROM (
      SELECT *, CASE WHEN r1 THEN t END AS s1 FROM hits
    )
  )
),
windows AS (
  SELECT *, coalesce(chain_t >= t - span, FALSE) AS holds
  FROM (
    SELECT *,
      2 AS n,
      min(t) FILTER (WHERE r1) OVER w AS first_t
    FROM (SELECT *, to_seconds(300) AS span FROM chain)
    WINDOW w AS (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
runs AS (
  SELECT *, sum(opens) OVER (PARTITION BY k1, k2 ORDER BY t RANGE UNBOUNDED PRECEDING) AS run
  FROM (
    SELECT *, CASE WHEN lag(t) OVER (PARTITION BY k1, k2 ORDER BY t) >= cover_t THEN 0 ELSE 1 END AS opens
    FROM (
      SELECT *, min(first_t) FILTER (WHERE holds) OVER (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS cover_t
      FROM windows
    )
    WHERE cover_t <= t
  )
)
SELECT
  min(t) AS window_start,
  max(t) AS window_end,
  k1 AS "TargetUserName",
  k2 AS "Computer",
  max(n) FILTER (WHERE holds) AS value,
  count(*) AS event_count,
  count(*) FILTER (WHERE r1) AS "many_failed_logons",
  count(*) FILTER (WHERE r2) AS "successful_logon"
FROM runs
GROUP BY k1, k2, run
ORDER BY 1, 3, 4;
-- placeholders:
WITH matched AS MATERIALIZED (
  SELECT *
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", ?) THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS t,
      (coalesce("Channel" ILIKE ? ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)) AS m1,
      (coalesce("Channel" ILIKE ? ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)) AS m2,
      "TargetUserName" AS c1,
      "Computer" AS c2
    FROM "events"
  )
  WHERE (m1 OR m2) AND t BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999'
),
numbered AS MATERIALIZED (
  SELECT row_number() OVER () AS e, * FROM matched
),
hits_1 AS MATERIALIZED (
  SELECT e, t, k1, k2, bool_or(i = 1) AS r1
  FROM (
    SELECT e, t, 1 AS i, c1 AS k1, c2 AS k2 FROM numbered WHERE m1
  )
  WHERE k1 IS NOT NULL AND k2 IS NOT NULL
  GROUP BY e, t, k1, k2
),
windows_1 AS (
  SELECT *, n >= ? AS holds
  FROM (
    SELECT *,
      count(*) OVER w AS n,
      min(t) OVER w AS first_t
    FROM (SELECT *, to_seconds(?) AS span FROM hits_1)
    WINDOW w AS (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
fires_1 AS (
  SELECT e, t, k1, k2
  FROM windows_1
  WHERE holds
),
hits AS MATERIALIZED (
  SELECT e, t, k1, k2, bool_or(i = 1) AS r1, bool_or(i = 2) AS r2
  FROM (
    SELECT e, x.t, 1 AS i, x.k1 AS k1, x.k2 AS k2 FROM fires_1 AS x JOIN numbered USING (e)
    UNION ALL
    SELECT e, t, 2 AS i, c1 AS k1, c2 AS k2 FROM numbered WHERE m2
  )
  WHERE k1 IS NOT NULL AND k2 IS NOT NULL
  GROUP BY e, t, k1, k2
),
chain AS (
  SELECT *, s2 AS chain_t
  FROM (
    SELECT *, CASE WHEN r2 THEN max(s1) OVER (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW EXCLUDE CURRENT ROW) END AS s2
    FROM (
      SELECT *, CASE WHEN r1 THEN t END AS s1 FROM hits
    )
  )
),
windows AS (
  SELECT *, coalesce(chain_t >= t - span, FALSE) AS holds
  FROM (
    SELECT *,
      2 AS n,
      min(t) FILTER (WHERE r1) OVER w AS first_t
    FROM (SELECT *, to_seconds(?) AS span FROM chain)
    WINDOW w AS (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN span PRECEDING AND CURRENT ROW)
  )
),
runs AS (
  SELECT *, sum(opens) OVER (PARTITION BY k1, k2 ORDER BY t RANGE UNBOUNDED PRECEDING) AS run
  FROM (
    SELECT *, CASE WHEN lag(t) OVER (PARTITION BY k1, k2 ORDER BY t) >= cover_t THEN 0 ELSE 1 END AS opens
    FROM (
      SELECT *, min(first_t) FILTER (WHERE holds) OVER (PARTITION BY k1, k2 ORDER BY t RANGE BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) AS cover_t
      FROM windows
    )
    WHERE cover_t <= t
  )
)
SELECT
  min(t) AS window_start,
  max(t) AS window_end,
  k1 AS "TargetUserName",
  k2 AS "Computer",
  max(n) FILTER (WHERE holds) AS value,
  count(*) AS event_count,
  count(*) FILTER (WHERE r1) AS "many_failed_logons",
  count(*) FILTER (WHERE r2) AS "successful_logon"
FROM runs
GROUP BY k1, k2, run
ORDER BY 1, 3, 4;
-- params: ['\\d:\\d\\d(:\\d\\d(\\.\\d+)?)?([zZ]|[+-]\\d\\d(:?\\d\\d)?)$', 'Security', '4625', 'Security', '4624', 10, 300, 300]
