SELECT *
FROM "events"
WHERE (
  (
    coalesce(
      (
        starts_with("DestinationIp", '172.16.')
        OR starts_with("DestinationIp", '172.17.')
        OR starts_with("DestinationIp", '172.18.')
        OR starts_with("DestinationIp", '172.19.')
        OR starts_with("DestinationIp", '172.20.')
        OR starts_with("DestinationIp", '172.21.')
        OR starts_with("DestinationIp", '172.22.')
        OR starts_with("DestinationIp", '172.23.')
        OR starts_with("DestinationIp", '172.24.')
        OR starts_with("DestinationIp", '172.25.')
        OR starts_with("DestinationIp", '172.26.')
        OR starts_with("DestinationIp", '172.27.')
        OR starts_with("DestinationIp", '172.28.')
        OR starts_with("DestinationIp", '172.29.')
        OR starts_with("DestinationIp", '172.30.')
        OR starts_with("DestinationIp", '172.31.')
        OR (
          regexp_matches(lower("DestinationIp"), '^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$')
          AND (contains(lower("DestinationIp"), '::') OR len(regexp_extract_all(lower("DestinationIp"), '[0-9a-f]+')) = 8)
          AND lpad(split_part(trim(replace(lower("DestinationIp"), '::', ':' || repeat('0:', 8 - len(regexp_extract_all(lower("DestinationIp"), '[0-9a-f]+')))), ':'), ':', 1), 4, '0') BETWEEN 'fe80' AND 'febf'
        )
        OR "DestinationIp" IN ('1.2.3.0', '1.2.3.1', '1.2.3.2', '1.2.3.3')
      ),
      FALSE
    )
    AND coalesce(TRY_CAST("DestinationPort" AS DOUBLE) >= 1024, FALSE)
    AND "SourceHostname" IS NOT NULL
  )
  OR coalesce(
    (
      "CommandLine" LIKE '%aHR0cDovL%' ESCAPE '\'
      OR "CommandLine" LIKE '%h0dHA6Ly%' ESCAPE '\'
      OR "CommandLine" LIKE '%odHRwOi8v%' ESCAPE '\'
    ),
    FALSE
  )
);
-- placeholders:
SELECT *
FROM "events"
WHERE (
  (
    coalesce(
      (
        starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR starts_with("DestinationIp", ?)
        OR (
          regexp_matches(lower("DestinationIp"), ?)
          AND (contains(lower("DestinationIp"), '::') OR len(regexp_extract_all(lower("DestinationIp"), '[0-9a-f]+')) = 8)
          AND lpad(split_part(trim(replace(lower("DestinationIp"), '::', ':' || repeat('0:', 8 - len(regexp_extract_all(lower("DestinationIp"), '[0-9a-f]+')))), ':'), ':', 1), 4, '0') BETWEEN ? AND ?
        )
        OR "DestinationIp" IN (?, ?, ?, ?)
      ),
      FALSE
    )
    AND coalesce(TRY_CAST("DestinationPort" AS DOUBLE) >= ?, FALSE)
    AND "SourceHostname" IS NOT NULL
  )
  OR coalesce(
    (
      "CommandLine" LIKE ? ESCAPE '\'
      OR "CommandLine" LIKE ? ESCAPE '\'
      OR "CommandLine" LIKE ? ESCAPE '\'
    ),
    FALSE
  )
);
-- params: ['172.16.', '172.17.', '172.18.', '172.19.', '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.', '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.', '^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$', 'fe80', 'febf', '1.2.3.0', '1.2.3.1', '1.2.3.2', '1.2.3.3', 1024, '%aHR0cDovL%', '%h0dHA6Ly%', '%odHRwOi8v%']
