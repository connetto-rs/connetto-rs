-- Deployment policies applied after core, layer, schema.sql, roles.sql and content.sql.
ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY orders_p ON orders USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);  -- NOSONAR S1192, SQL DDL has no constants for the caller setting the three policies share

-- The same shape on the composite-key table, so its replica half is split the
-- same way and its INSTEAD OF triggers have to match a row on two key columns
-- rather than one.
ALTER TABLE order_lines ENABLE ROW LEVEL SECURITY;
CREATE POLICY order_lines_p ON order_lines USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);

-- The photo rows are visible to the owner of the order they hang off, and the
-- owner is repeated on the row as it is on order_lines, so the comparison
-- settles from the row itself. The file server's visibility function consults
-- exactly this table under the caller's identity.
--
-- This one also admits a caller holding a share key naming the owner, which
-- is chapter 12's union row. The keys arrive as one delimited setting because
-- a policy compares against bound values, and both ends read that setting the
-- same way: Postgres splits it with string_to_array, and the replica's
-- translation turns the whole membership test into a search over the same
-- string.
--
-- A photo posted to a team is visible to every member of the team, the way
-- the team's notes are, so a member's device in camp can be served it by
-- another member's. Only its owner writes a photo, and only into a team the
-- owner belongs to, so a member removed from a team has the photos it posts
-- there refused.
ALTER TABLE photos ENABLE ROW LEVEL SECURITY;
CREATE POLICY photos_read ON photos FOR SELECT USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
);
CREATE POLICY photos_team_read ON photos FOR SELECT TO authenticated USING (
  (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
);
CREATE POLICY photos_insert ON photos FOR INSERT TO authenticated WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND (team_id IS NULL
    OR (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_update ON photos FOR UPDATE TO authenticated USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
) WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND (team_id IS NULL
    OR (team_namespace_id, team_id) IN (SELECT team_namespace_id, team_id FROM team_members WHERE user_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_anon_insert ON photos FOR INSERT TO anon WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND team_id IS NULL
);
CREATE POLICY photos_anon_update ON photos FOR UPDATE TO anon USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
) WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND team_id IS NULL
);
CREATE POLICY photos_delete ON photos FOR DELETE USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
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
