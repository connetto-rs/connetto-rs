-- The row-level security the backend enforces on the synced tables, kept apart
-- from schema.sql because the two reach the server as separate documents:
-- schema.sql feeds CONNETTO_PG_DDL and is what clients sync, this file feeds
-- CONNETTO_PG_POLICIES and is what the authorization model is derived from.
-- Apply both to Postgres, this one last, after schema.sql, the file server
-- DDL, the epoch DDL, roles.sql and content.sql.
-- build.rs translates the pair together, which is what splits the replica's
-- orders into a backing table, a view of the logical name, and INSTEAD OF
-- triggers. The caller is read from app.user_id, which the server binds per
-- transaction and the replica answers with the registered current_app_user()
-- function, so both ends compare against the same identity.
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
  OR team_id IN (SELECT team_id FROM team_members WHERE member_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
);
CREATE POLICY photos_insert ON photos FOR INSERT WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND (team_id IS NULL
    OR team_id IN (SELECT team_id FROM team_members WHERE member_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_update ON photos FOR UPDATE USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
) WITH CHECK (
  (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
    OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ',')))
  AND (team_id IS NULL
    OR team_id IN (SELECT team_id FROM team_members WHERE member_id = NULLIF(current_setting('app.user_id', true), '')::uuid))
);
CREATE POLICY photos_delete ON photos FOR DELETE USING (
  owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid
  OR owner_id::text = ANY(string_to_array(current_setting('app.subjects', true), ','))
);

-- The membership rows carry no policy of their own. A policy on the table
-- that holds the membership has to read that same table to answer who is a
-- member, and PostgreSQL refuses that loop for a reader the table does not
-- own. The roster is the demo's shared reference data, and the note rows are
-- what the membership gates.

-- Every account reads every team row, the shared reference data a membership
-- names. No policy admits a write, and roles.sql revokes them besides.
ALTER TABLE teams ENABLE ROW LEVEL SECURITY;
CREATE POLICY teams_read ON teams FOR SELECT USING (true);

-- The notes of a team settle from the membership rows the replica syncs, so
-- the write of an author the replica knows only through those rows settles
-- the same way on every end of the team.
ALTER TABLE team_notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY team_notes_p ON team_notes USING (
  team_id IN (SELECT team_id FROM team_members WHERE member_id = NULLIF(current_setting('app.user_id', true), '')::uuid)
);

-- An account reads its own name and the names of everyone sharing a team
-- with it, read through the membership rows the replica syncs. No subquery
-- names a column of the row, so PostgreSQL computes each set once per
-- statement, and the caller is read once as a scalar subquery.
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY users_read ON users FOR SELECT USING (
  id = (SELECT NULLIF(current_setting('app.user_id', true), '')::uuid)
  OR id IN (SELECT member_id FROM team_members WHERE team_id IN (
    SELECT team_id FROM team_members WHERE member_id = (SELECT NULLIF(current_setting('app.user_id', true), '')::uuid)))
);
