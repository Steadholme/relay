\set ON_ERROR_STOP on

BEGIN;

ALTER TABLE routes
    ADD COLUMN IF NOT EXISTS internal_only BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS require_permission TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS permission_resource TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS risk TEXT NOT NULL DEFAULT '';

INSERT INTO routes
    (name, host, path_prefix, upstream, protected, auth, waf, require_group,
     internal_only, require_permission, permission_resource, risk, require_scope)
VALUES
    ('cpa-root', 'cpa.w33d.xyz', '/', 'http://cpa-console:8318',
     TRUE, 'sso', FALSE, '', TRUE, 'cpa.console.enter', 'route:cpa-root', 'critical', '')
ON CONFLICT (name) DO UPDATE SET
    host = EXCLUDED.host,
    path_prefix = EXCLUDED.path_prefix,
    upstream = EXCLUDED.upstream,
    protected = EXCLUDED.protected,
    auth = EXCLUDED.auth,
    waf = EXCLUDED.waf,
    require_group = EXCLUDED.require_group,
    internal_only = EXCLUDED.internal_only,
    require_permission = EXCLUDED.require_permission,
    permission_resource = EXCLUDED.permission_resource,
    risk = EXCLUDED.risk,
    require_scope = EXCLUDED.require_scope;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM routes
        WHERE name = 'cpa-root'
          AND host = 'cpa.w33d.xyz'
          AND path_prefix = '/'
          AND upstream = 'http://cpa-console:8318'
          AND protected IS TRUE
          AND auth = 'sso'
          AND waf IS FALSE
          AND require_group = ''
          AND internal_only IS TRUE
          AND require_permission = 'cpa.console.enter'
          AND permission_resource = 'route:cpa-root'
          AND risk = 'critical'
          AND require_scope = ''
    ) THEN
        RAISE EXCEPTION 'cpa-root route postcondition failed';
    END IF;
END
$$;

COMMIT;

SELECT name, host, path_prefix, upstream, auth, require_group, internal_only,
       require_permission, permission_resource, risk, waf
FROM routes
WHERE name = 'cpa-root';
