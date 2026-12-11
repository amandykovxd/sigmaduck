SELECT *
FROM "events"
WHERE (
  (
    coalesce("Channel" ILIKE 'Microsoft-Windows-Sysmon/Operational' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '1' ESCAPE '\', FALSE)
    AND coalesce("Image" ILIKE '%\\certutil.exe' ESCAPE '\', FALSE)
    AND coalesce("CommandLine" ILIKE '%urlcache%' ESCAPE '\', FALSE)
  )
  OR (
    coalesce("Channel" ILIKE 'Security' ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE '4688' ESCAPE '\', FALSE)
    AND coalesce("NewProcessName" ILIKE '%\\certutil.exe' ESCAPE '\', FALSE)
    AND coalesce("CommandLine" ILIKE '%urlcache%' ESCAPE '\', FALSE)
  )
);
-- placeholders:
SELECT *
FROM "events"
WHERE (
  (
    coalesce("Channel" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("Image" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("CommandLine" ILIKE ? ESCAPE '\', FALSE)
  )
  OR (
    coalesce("Channel" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("EventID" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("NewProcessName" ILIKE ? ESCAPE '\', FALSE)
    AND coalesce("CommandLine" ILIKE ? ESCAPE '\', FALSE)
  )
);
-- params: ['Microsoft-Windows-Sysmon/Operational', '1', '%\\\\certutil.exe', '%urlcache%', 'Security', '4688', '%\\\\certutil.exe', '%urlcache%']
