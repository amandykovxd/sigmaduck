SELECT
  "__sigmaduck_window" AS window_start,
  "__sigmaduck_window" + to_seconds(600) AS window_end,
  "__sigmaduck_group" AS "ParentImage",
  count(DISTINCT "__sigmaduck_value") AS value,
  count(*) AS event_count
FROM (
  SELECT *, CASE WHEN "__sigmaduck_time" BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999' THEN time_bucket(to_seconds(600), "__sigmaduck_time", TIMESTAMP '1970-01-01 00:00:00') END AS "__sigmaduck_window"
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", '\d:\d\d(:\d\d(\.\d+)?)?([zZ]|[+-]\d\d(:?\d\d)?)$') THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS "__sigmaduck_time",
      CASE WHEN "__sigmaduck_part_0" THEN "ParentImage" ELSE "ParentProcessName" END AS "__sigmaduck_group",
      "CommandLine" AS "__sigmaduck_value"
    FROM (
      SELECT *, (coalesce("Channel" ILIKE 'Microsoft-Windows-Sysmon/Operational' ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE '1' ESCAPE '\', FALSE) AND coalesce("ParentImage" ILIKE '%\\powershell.exe' ESCAPE '\', FALSE) AND coalesce("Image" ILIKE '%\\nslookup.exe' ESCAPE '\', FALSE)) AS "__sigmaduck_part_0"
      FROM (
        SELECT *
        FROM "events"
        WHERE (
          (
            coalesce("Channel" ILIKE 'Microsoft-Windows-Sysmon/Operational' ESCAPE '\', FALSE)
            AND coalesce("EventID" ILIKE '1' ESCAPE '\', FALSE)
            AND coalesce("ParentImage" ILIKE '%\\powershell.exe' ESCAPE '\', FALSE)
            AND coalesce("Image" ILIKE '%\\nslookup.exe' ESCAPE '\', FALSE)
          )
          OR (
            coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE)
            AND coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
            AND coalesce("ParentProcessName" ILIKE '%\\powershell.exe' ESCAPE '\', FALSE)
            AND coalesce("NewProcessName" ILIKE '%\\nslookup.exe' ESCAPE '\', FALSE)
          )
        )
      )
    )
  )
)
WHERE "__sigmaduck_window" IS NOT NULL AND "__sigmaduck_group" IS NOT NULL
GROUP BY "__sigmaduck_window", "__sigmaduck_group"
HAVING count(DISTINCT "__sigmaduck_value") > 100
ORDER BY "__sigmaduck_window", "__sigmaduck_group";
-- placeholders:
SELECT
  "__sigmaduck_window" AS window_start,
  "__sigmaduck_window" + to_seconds(?) AS window_end,
  "__sigmaduck_group" AS "ParentImage",
  count(DISTINCT "__sigmaduck_value") AS value,
  count(*) AS event_count
FROM (
  SELECT *, CASE WHEN "__sigmaduck_time" BETWEEN TIMESTAMP '0001-01-01' AND TIMESTAMP '9999-12-31 23:59:59.999999' THEN time_bucket(to_seconds(?), "__sigmaduck_time", TIMESTAMP '1970-01-01 00:00:00') END AS "__sigmaduck_window"
  FROM (
    SELECT
      CASE WHEN regexp_matches("TimeCreated", ?) THEN timezone('UTC', TRY_CAST("TimeCreated" AS TIMESTAMPTZ)) ELSE TRY_CAST("TimeCreated" AS TIMESTAMP) END AS "__sigmaduck_time",
      CASE WHEN "__sigmaduck_part_0" THEN "ParentImage" ELSE "ParentProcessName" END AS "__sigmaduck_group",
      "CommandLine" AS "__sigmaduck_value"
    FROM (
      SELECT *, (coalesce("Channel" ILIKE ? ESCAPE '\', FALSE) AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE) AND coalesce("ParentImage" ILIKE ? ESCAPE '\', FALSE) AND coalesce("Image" ILIKE ? ESCAPE '\', FALSE)) AS "__sigmaduck_part_0"
      FROM (
        SELECT *
        FROM "events"
        WHERE (
          (
            coalesce("Channel" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("ParentImage" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("Image" ILIKE ? ESCAPE '\', FALSE)
          )
          OR (
            coalesce("Channel" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("ParentProcessName" ILIKE ? ESCAPE '\', FALSE)
            AND coalesce("NewProcessName" ILIKE ? ESCAPE '\', FALSE)
          )
        )
      )
    )
  )
)
WHERE "__sigmaduck_window" IS NOT NULL AND "__sigmaduck_group" IS NOT NULL
GROUP BY "__sigmaduck_window", "__sigmaduck_group"
HAVING count(DISTINCT "__sigmaduck_value") > ?
ORDER BY "__sigmaduck_window", "__sigmaduck_group";
-- params: [600, 600, '\\d:\\d\\d(:\\d\\d(\\.\\d+)?)?([zZ]|[+-]\\d\\d(:?\\d\\d)?)$', 'Microsoft-Windows-Sysmon/Operational', '1', '%\\\\powershell.exe', '%\\\\nslookup.exe', 'Microsoft-Windows-Sysmon/Operational', '1', '%\\\\powershell.exe', '%\\\\nslookup.exe', 'Security', '4688', '%\\\\powershell.exe', '%\\\\nslookup.exe', 100]
