SELECT *
FROM "events"
WHERE (
  (
    (
      coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
      OR coalesce(regexp_matches("Image", '(?i)\\(rundll32|regsvr32)\.exe$'), FALSE)
      OR coalesce(regexp_matches("OriginalFileName", '(?is)(?:^RUNDLL32\.EXE$|^REGSVR32\.EXE$)'), FALSE)
      OR coalesce(regexp_matches("CommandLine", '(?is)(?: \-s | \/s | –s | —s | ―s )'), FALSE)
    )
    AND NOT (
      (coalesce("User" ILIKE '%$' ESCAPE '\', FALSE) OR coalesce("IntegrityLevel" = 'System', FALSE))
    )
  )
  OR (CAST(coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE) AS INTEGER) + CAST((coalesce(regexp_matches("Image", '(?i)\\(rundll32|regsvr32)\.exe$'), FALSE) OR coalesce(regexp_matches("OriginalFileName", '(?is)(?:^RUNDLL32\.EXE$|^REGSVR32\.EXE$)'), FALSE)) AS INTEGER) + CAST(coalesce(regexp_matches("CommandLine", '(?is)(?: \-s | \/s | –s | —s | ―s )'), FALSE) AS INTEGER) >= 2)
);
-- placeholders:
SELECT *
FROM "events"
WHERE (
  (
    (
      coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
      OR coalesce(regexp_matches("Image", ?), FALSE)
      OR coalesce(regexp_matches("OriginalFileName", ?), FALSE)
      OR coalesce(regexp_matches("CommandLine", ?), FALSE)
    )
    AND NOT (
      (coalesce("User" ILIKE ? ESCAPE '\', FALSE) OR coalesce("IntegrityLevel" = ?, FALSE))
    )
  )
  OR (CAST(coalesce("EventID" ILIKE ? ESCAPE '\', FALSE) AS INTEGER) + CAST((coalesce(regexp_matches("Image", ?), FALSE) OR coalesce(regexp_matches("OriginalFileName", ?), FALSE)) AS INTEGER) + CAST(coalesce(regexp_matches("CommandLine", ?), FALSE) AS INTEGER) >= 2)
);
-- params: ['4688', '(?i)\\\\(rundll32|regsvr32)\\.exe$', '(?is)(?:^RUNDLL32\\.EXE$|^REGSVR32\\.EXE$)', '(?is)(?: \\-s | \\/s | –s | —s | ―s )', '%$', 'System', '4688', '(?i)\\\\(rundll32|regsvr32)\\.exe$', '(?is)(?:^RUNDLL32\\.EXE$|^REGSVR32\\.EXE$)', '(?is)(?: \\-s | \\/s | –s | —s | ―s )']
