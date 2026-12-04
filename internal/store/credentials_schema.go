// SPDX-License-Identifier: BUSL-1.1
package store

import "strings"

// credentialSchema lets a tenant administrator manage the tenant's service
// credentials (ADR 0092). Tokens stay in cratectl_private, which the runtime
// role cannot read; four SECURITY DEFINER functions act only for an active
// admin credential of the transaction's tenant and never return a token or
// its hash.
const credentialSchema = `
ALTER TABLE cratectl_private.tokens ADD COLUMN id text NOT NULL DEFAULT 'ctk_'||replace(gen_random_uuid()::text,'-','');
ALTER TABLE cratectl_private.tokens ADD CONSTRAINT token_id_unique UNIQUE (id);
ALTER TABLE cratectl_private.tokens ADD CONSTRAINT token_id_format CHECK (id ~ '^ctk_[a-f0-9]{32}$');
ALTER TABLE cratectl_private.tokens ADD COLUMN created_at timestamptz;
ALTER TABLE cratectl_private.tokens ALTER COLUMN created_at SET DEFAULT clock_timestamp();
ALTER TABLE cratectl_private.tokens ADD COLUMN created_by text;
ALTER TABLE cratectl_private.tokens ADD COLUMN description text NOT NULL DEFAULT '' CHECK (octet_length(description)<=256);
ALTER TABLE cratectl_private.tokens ADD COLUMN revoked_at timestamptz;
ALTER TABLE cratectl_private.tokens ADD COLUMN revoked_by text;
CREATE INDEX token_tenant_id ON cratectl_private.tokens(tenant, id COLLATE "C");

CREATE FUNCTION cratectl_private.credential_admin(caller text) RETURNS TABLE(tenant text, actor text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT k.tenant,k.actor FROM cratectl_private.tokens k
 WHERE k.hash=caller AND k.role='admin' AND NOT k.revoked AND k.expires_at>clock_timestamp()
  AND k.tenant=current_setting('cratectl.tenant',true)
$$;
REVOKE ALL ON FUNCTION cratectl_private.credential_admin(text) FROM PUBLIC;

CREATE FUNCTION cratectl.credentials_list(caller text, after_id text, page integer)
 RETURNS TABLE(id text, actor text, role text, description text, created_at timestamptz, created_by text,
  expires_at timestamptz, revoked boolean, revoked_at timestamptz, revoked_by text)
 LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE admin record;
BEGIN
 SELECT * INTO admin FROM cratectl_private.credential_admin(caller);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'credential administration requires an active admin credential' USING ERRCODE='42501';
 END IF;
 RETURN QUERY SELECT k.id,k.actor,k.role,k.description,k.created_at,k.created_by,k.expires_at,k.revoked,k.revoked_at,k.revoked_by
  FROM cratectl_private.tokens k WHERE k.tenant=admin.tenant AND k.id COLLATE "C">after_id
  ORDER BY k.id COLLATE "C" LIMIT least(greatest(page,1),1001);
END $$;

CREATE FUNCTION cratectl.credential_issue(caller text, token_hash text, new_actor text, new_role text,
 new_expires timestamptz, new_description text)
 RETURNS TABLE(id text, created_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE admin record;
BEGIN
 SELECT * INTO admin FROM cratectl_private.credential_admin(caller);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'credential administration requires an active admin credential' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_actor !~ '^[a-z][a-z0-9-]{0,62}$' OR new_role NOT IN ('reader','writer','admin')
  OR new_expires<=clock_timestamp() OR new_expires>clock_timestamp()+interval '400 days' OR octet_length(new_description)>256 THEN
  RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
 END IF;
 RETURN QUERY INSERT INTO cratectl_private.tokens AS k(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,admin.tenant,new_actor,new_role,new_expires,admin.actor,new_description) RETURNING k.id,k.created_at;
END $$;

CREATE FUNCTION cratectl.credential_revoke(caller text, target text, not_after timestamptz)
 RETURNS TABLE(actor text, role text, state text, expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE admin record; k record;
BEGIN
 SELECT * INTO admin FROM cratectl_private.credential_admin(caller);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'credential administration requires an active admin credential' USING ERRCODE='42501';
 END IF;
 SELECT t.hash,t.actor,t.role,t.revoked,t.expires_at INTO k FROM cratectl_private.tokens t
  WHERE t.tenant=admin.tenant AND t.id=target FOR UPDATE;
 IF NOT FOUND THEN
  RETURN;
 END IF;
 IF k.revoked THEN
  RETURN QUERY SELECT k.actor,k.role,'revoked'::text,k.expires_at;
  RETURN;
 END IF;
 IF k.hash=caller AND not_after<=clock_timestamp() THEN
  RAISE EXCEPTION 'a credential cannot revoke itself at once' USING ERRCODE='55000';
 END IF;
 IF k.role='admin' AND k.expires_at>clock_timestamp() AND NOT EXISTS (SELECT 1 FROM cratectl_private.tokens o
  WHERE o.tenant=admin.tenant AND o.hash<>k.hash AND o.role='admin' AND NOT o.revoked AND o.expires_at>clock_timestamp()) THEN
  RAISE EXCEPTION 'the last active admin credential cannot be revoked' USING ERRCODE='55000';
 END IF;
 IF not_after>clock_timestamp() THEN
  UPDATE cratectl_private.tokens t SET expires_at=least(t.expires_at,not_after) WHERE t.hash=k.hash;
  RETURN QUERY SELECT k.actor,k.role,'expiring'::text,least(k.expires_at,not_after);
  RETURN;
 END IF;
 UPDATE cratectl_private.tokens t SET revoked=true,revoked_at=clock_timestamp(),revoked_by=admin.actor WHERE t.hash=k.hash;
 RETURN QUERY SELECT k.actor,k.role,'revoked'::text,k.expires_at;
END $$;

CREATE FUNCTION cratectl.credential_rotate(caller text, target text, token_hash text, new_expires timestamptz, not_after timestamptz)
 RETURNS TABLE(id text, actor text, role text, created_at timestamptz, old_state text, old_expires_at timestamptz)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
#variable_conflict use_column
DECLARE admin record; k record; created record;
BEGIN
 SELECT * INTO admin FROM cratectl_private.credential_admin(caller);
 IF NOT FOUND THEN
  RAISE EXCEPTION 'credential administration requires an active admin credential' USING ERRCODE='42501';
 END IF;
 IF token_hash !~ '^[a-f0-9]{64}$' OR new_expires<=clock_timestamp() OR new_expires>clock_timestamp()+interval '400 days' THEN
  RAISE EXCEPTION 'invalid credential request' USING ERRCODE='22023';
 END IF;
 SELECT t.hash,t.actor,t.role,t.description,t.expires_at INTO k FROM cratectl_private.tokens t
  WHERE t.tenant=admin.tenant AND t.id=target AND t.role<>'worker' AND NOT t.revoked AND t.expires_at>clock_timestamp() FOR UPDATE;
 IF NOT FOUND THEN
  RETURN;
 END IF;
 IF k.hash=caller AND not_after<=clock_timestamp() THEN
  RAISE EXCEPTION 'a credential cannot revoke itself at once' USING ERRCODE='55000';
 END IF;
 INSERT INTO cratectl_private.tokens AS n(hash,tenant,actor,role,expires_at,created_by,description)
  VALUES(token_hash,admin.tenant,k.actor,k.role,new_expires,admin.actor,k.description) RETURNING n.id,n.created_at INTO created;
 IF not_after>clock_timestamp() THEN
  UPDATE cratectl_private.tokens t SET expires_at=least(t.expires_at,not_after) WHERE t.hash=k.hash;
  RETURN QUERY SELECT created.id,k.actor,k.role,created.created_at,'expiring'::text,least(k.expires_at,not_after);
 ELSE
  UPDATE cratectl_private.tokens t SET revoked=true,revoked_at=clock_timestamp(),revoked_by=admin.actor WHERE t.hash=k.hash;
  RETURN QUERY SELECT created.id,k.actor,k.role,created.created_at,'revoked'::text,k.expires_at;
 END IF;
END $$;
`

// credentialFunctions are the runtime role's only path to credential records.
var credentialFunctions = []string{
	"cratectl.credentials_list(text,text,integer)",
	"cratectl.credential_issue(text,text,text,text,timestamp with time zone,text)",
	"cratectl.credential_revoke(text,text,timestamp with time zone)",
	"cratectl.credential_rotate(text,text,text,timestamp with time zone,timestamp with time zone)",
}

func credentialGrants() string {
	var b strings.Builder
	for _, f := range credentialFunctions {
		b.WriteString("REVOKE ALL ON FUNCTION " + f + " FROM PUBLIC;GRANT EXECUTE ON FUNCTION " + f + " TO cratectl_app;")
	}
	return b.String()
}

var credentialSchemaStateBody = strings.Replace(frozenSchemaStateBody, migrationSafetySQL(), credentialSafetySQL(), 1)

// credentialSafetySQL extends the previous migration's safety check: the
// runtime role still holds no privilege on the token table or the private
// admin check, and each credential function is a SECURITY DEFINER function
// with a fixed search path that it may execute.
func credentialSafetySQL() string {
	checks := []string{}
	for _, f := range credentialFunctions {
		checks = append(checks, `has_function_privilege('cratectl_app','`+f+`','EXECUTE') AND EXISTS (SELECT 1 FROM pg_proc p WHERE p.oid='`+f+`'::regprocedure AND p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog'])`)
	}
	return `SELECT (` + casReclaimSafetySQL() + `) AND
 NOT has_table_privilege('cratectl_app','cratectl_private.tokens','SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AND
 NOT has_function_privilege('cratectl_app','cratectl_private.credential_admin(text)','EXECUTE') AND
 ` + strings.Join(checks, " AND\n ")
}
