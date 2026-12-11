SELECT *
FROM "events"
WHERE (
  (
    (
      coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
      OR coalesce(regexp_matches("Image", '(?i)\\(rundll32|regsvr32)\.exe$'), FALSE)
      OR coalesce(
        (
          "OriginalFileName" ILIKE 'RUNDLL32.EXE' ESCAPE '\'
          OR "OriginalFileName" ILIKE 'REGSVR32.EXE' ESCAPE '\'
        ),
        FALSE
      )
      OR coalesce(
        (
          "CommandLine" ILIKE '% -s %' ESCAPE '\'
          OR "CommandLine" ILIKE '% /s %' ESCAPE '\'
          OR "CommandLine" ILIKE '% –s %' ESCAPE '\'
          OR "CommandLine" ILIKE '% —s %' ESCAPE '\'
          OR "CommandLine" ILIKE '% ―s %' ESCAPE '\'
        ),
        FALSE
      )
    )
    AND NOT (
      (coalesce("User" ILIKE '%$' ESCAPE '\', FALSE) OR coalesce("IntegrityLevel" = 'System', FALSE))
    )
  )
  OR (CAST(coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE) AS INTEGER) + CAST((coalesce(regexp_matches("Image", '(?i)\\(rundll32|regsvr32)\.exe$'), FALSE) OR coalesce(("OriginalFileName" ILIKE 'RUNDLL32.EXE' ESCAPE '\' OR "OriginalFileName" ILIKE 'REGSVR32.EXE' ESCAPE '\'), FALSE)) AS INTEGER) + CAST(coalesce(("CommandLine" ILIKE '% -s %' ESCAPE '\' OR "CommandLine" ILIKE '% /s %' ESCAPE '\' OR "CommandLine" ILIKE '% –s %' ESCAPE '\' OR "CommandLine" ILIKE '% —s %' ESCAPE '\' OR "CommandLine" ILIKE '% ―s %' ESCAPE '\'), FALSE) AS INTEGER) >= 2)
);
-- placeholders:
SELECT *
FROM "events"
WHERE (
  (
    (
      coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
      OR coalesce(regexp_matches("Image", ?), FALSE)
      OR coalesce(
        (
          "OriginalFileName" ILIKE ? ESCAPE '\'
          OR "OriginalFileName" ILIKE ? ESCAPE '\'
        ),
        FALSE
      )
      OR coalesce(
        (
          "CommandLine" ILIKE ? ESCAPE '\'
          OR "CommandLine" ILIKE ? ESCAPE '\'
          OR "CommandLine" ILIKE ? ESCAPE '\'
          OR "CommandLine" ILIKE ? ESCAPE '\'
          OR "CommandLine" ILIKE ? ESCAPE '\'
        ),
        FALSE
      )
    )
    AND NOT (
      (coalesce("User" ILIKE ? ESCAPE '\', FALSE) OR coalesce("IntegrityLevel" = ?, FALSE))
    )
  )
  OR (CAST(coalesce("EventID" ILIKE ? ESCAPE '\', FALSE) AS INTEGER) + CAST((coalesce(regexp_matches("Image", ?), FALSE) OR coalesce(("OriginalFileName" ILIKE ? ESCAPE '\' OR "OriginalFileName" ILIKE ? ESCAPE '\'), FALSE)) AS INTEGER) + CAST(coalesce(("CommandLine" ILIKE ? ESCAPE '\' OR "CommandLine" ILIKE ? ESCAPE '\' OR "CommandLine" ILIKE ? ESCAPE '\' OR "CommandLine" ILIKE ? ESCAPE '\' OR "CommandLine" ILIKE ? ESCAPE '\'), FALSE) AS INTEGER) >= 2)
);
-- params: ['4688', '(?i)\\\\(rundll32|regsvr32)\\.exe$', 'RUNDLL32.EXE', 'REGSVR32.EXE', '% -s %', '% /s %', '% –s %', '% —s %', '% ―s %', '%$', 'System', '4688', '(?i)\\\\(rundll32|regsvr32)\\.exe$', 'RUNDLL32.EXE', 'REGSVR32.EXE', '% -s %', '% /s %', '% –s %', '% —s %', '% ―s %']
