-- Deployment policies applied after core, layer, schema.sql, roles.sql and content.sql.
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_p ON orders USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);  -- NOSONAR S1192, SQL DDL has no constants for the caller setting the three policies share

-- The same shape on the composite-key table, so its replica half is split the
-- same way and its INSTEAD OF triggers have to match a row on two key columns
-- rather than one.
ALTER TABLE order_lines ENABLE ROW LEVEL SECURITY;
CREATE POLICY order_lines_p ON order_lines USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);

-- Photos admit their owner and the holders of core grants.
ALTER TABLE photos ENABLE ROW LEVEL SECURITY;
CREATE POLICY photos_resource_live ON photos AS RESTRICTIVE USING (
  EXISTS (
    SELECT 1 FROM resources resource
    WHERE resource.namespace_id = photos.namespace_id AND resource.id = photos.id
      AND resource.created_by_id = photos.owner_id AND NOT resource.archived
  )
) WITH CHECK (
  EXISTS (
    SELECT 1 FROM resources resource
    WHERE resource.namespace_id = photos.namespace_id AND resource.id = photos.id
      AND resource.created_by_id = photos.owner_id AND NOT resource.archived
  )
);
CREATE POLICY photos_read ON photos FOR SELECT USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR (organization_namespace_id, organization_id) IN (SELECT * FROM authz.organization_resources_with('ownable', 'reader'))
  OR EXISTS (SELECT 1 FROM authz.residual_reader_resources reached
    WHERE reached.namespace_id = photos.namespace_id AND reached.id = photos.id)
);
CREATE POLICY photos_insert ON photos FOR INSERT TO authenticated WITH CHECK (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  AND (team_id IS NULL
    OR (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_update ON photos FOR UPDATE USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR EXISTS (
    SELECT 1 FROM grants permission
    WHERE permission.resource_namespace_id = photos.namespace_id
      AND permission.resource_id = photos.id
      AND permission.resource_kind = 'ownable'
      AND permission.role >= 'writer'
      AND NOT permission.resource_archived
      AND (permission.expires_at IS NULL OR permission.expires_at > now())
      AND (permission.grantee_namespace_id, permission.grantee_id) IN (SELECT * FROM authz.caller_grantees())
  )
) WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR EXISTS (
      SELECT 1 FROM grants permission
      WHERE permission.resource_namespace_id = photos.namespace_id
        AND permission.resource_id = photos.id
        AND permission.resource_kind = 'ownable'
        AND permission.role >= 'writer'
        AND NOT permission.resource_archived
        AND (permission.expires_at IS NULL OR permission.expires_at > now())
        AND (permission.grantee_namespace_id, permission.grantee_id) IN (SELECT * FROM authz.caller_grantees())
    ))
  AND (team_id IS NULL
    OR (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_delete ON photos FOR DELETE USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR EXISTS (
    SELECT 1 FROM grants permission
    WHERE permission.resource_namespace_id = photos.namespace_id
      AND permission.resource_id = photos.id
      AND permission.resource_kind = 'ownable'
      AND permission.role >= 'writer'
      AND NOT permission.resource_archived
      AND (permission.expires_at IS NULL OR permission.expires_at > now())
      AND (permission.grantee_namespace_id, permission.grantee_id) IN (SELECT * FROM authz.caller_grantees())
  )
);

-- Every account reads the team labels.
ALTER TABLE team_names ENABLE ROW LEVEL SECURITY;
CREATE POLICY team_names_read ON team_names FOR SELECT USING (true);

ALTER TABLE team_notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY team_notes_p ON team_notes TO authenticated USING (
  (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
);

-- Accounts read their own names and their teammates' names.
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
CREATE POLICY profiles_read ON profiles FOR SELECT USING (
  user_id = (SELECT NULLIF(current_setting('app.user_id', true), '')::uuid)
);
CREATE POLICY profiles_teammates_read ON profiles FOR SELECT TO authenticated USING (
  user_id IN (SELECT user_id FROM team_members WHERE (team_namespace_id, team_id) IN (
    SELECT team_namespace_id, team_id FROM team_members WHERE user_id = (SELECT NULLIF(current_setting('app.user_id', true), '')::uuid)))
);
