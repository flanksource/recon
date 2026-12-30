-- phase: post
-- dependsOn: 022_finding_resources.sql
--
-- Give the repositories trivy scanned the identity every repository engine shares.
--
-- They were keyed on the engine, as `trivy/<target>/<clone url>`. OSV-Scanner and
-- Scorecard read the same repositories, so the key is now `git` and the URL without
-- its `.git` suffix. Without this the next scan would open a second resource beside
-- the first and leave the old one's findings behind on it.
--
-- Only targets that are repositories: trivy also types a scanned directory
-- `repository` when it holds a checkout, and that one keeps its own identity.
UPDATE resources r
SET provider = 'git',
    uid = regexp_replace(rtrim(r.uid, '/'), '\.git$', ''),
    name = regexp_replace(rtrim(r.name, '/'), '\.git$', '')
FROM targets t
WHERE r.provider = 'trivy'
  AND t.id = r.target_id
  AND t.provider = 'git-repository'
  AND NOT EXISTS (
    SELECT 1 FROM resources taken
    WHERE taken.provider = 'git' AND taken.scope = r.scope
      AND taken.uid = regexp_replace(rtrim(r.uid, '/'), '\.git$', '')
  );
