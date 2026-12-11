SELECT *
FROM "events"
WHERE (
  coalesce(
    ("Image" ILIKE '%\\cmd.exe' ESCAPE '\' OR "Image" ILIKE '%\\powershell.exe' ESCAPE '\'),
    FALSE
  )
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
  coalesce(
    ("Image" ILIKE ? ESCAPE '\' OR "Image" ILIKE ? ESCAPE '\'),
    FALSE
  )
  AND coalesce(
    ("CommandLine" ILIKE ? ESCAPE '\' AND "CommandLine" ILIKE ? ESCAPE '\'),
    FALSE
  )
  AND coalesce("ParentImage" ILIKE ? ESCAPE '\', FALSE)
  AND NOT ("User" IS NULL)
);
-- params: ['%\\\\cmd.exe', '%\\\\powershell.exe', '% -enc %', '%100\\%\\_%', 'C:\\\\Program Files\\\\%']
