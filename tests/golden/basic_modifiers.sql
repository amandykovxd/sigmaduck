SELECT *
FROM "events"
WHERE (
  coalesce(regexp_matches("Image", '(?is)(?:\\cmd\.exe$|\\powershell\.exe$)'), FALSE)
  AND coalesce(
    ("CommandLine" ILIKE '% -enc %' ESCAPE '\' AND "CommandLine" ILIKE '%100\%\_%' ESCAPE '\'),
    FALSE
  )
  AND coalesce("ParentImage" ILIKE 'C:\\Program Files\\%' ESCAPE '\', FALSE)
  AND NOT ("User" IS NULL)
);
-- placeholders:
SELECT *
FROM "events"
WHERE (
  coalesce(regexp_matches("Image", ?), FALSE)
  AND coalesce(
    ("CommandLine" ILIKE ? ESCAPE '\' AND "CommandLine" ILIKE ? ESCAPE '\'),
    FALSE
  )
  AND coalesce("ParentImage" ILIKE ? ESCAPE '\', FALSE)
  AND NOT ("User" IS NULL)
);
-- params: ['(?is)(?:\\\\cmd\\.exe$|\\\\powershell\\.exe$)', '% -enc %', '%100\\%\\_%', 'C:\\\\Program Files\\\\%']
