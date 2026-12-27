-- Demo catalogue and core organization, applied as the superuser.
BEGIN;
INSERT INTO products (id, name, price_cents) VALUES
  ('10000000-0000-4000-8000-000000000001', 'Espresso machine', 29900),
  ('10000000-0000-4000-8000-000000000002', 'Moka pot', 3400),
  ('10000000-0000-4000-8000-000000000003', 'Pour-over cone', 1900),
  ('10000000-0000-4000-8000-000000000004', 'Gooseneck kettle', 8900),
  ('10000000-0000-4000-8000-000000000005', 'French press', 2500),
  ('10000000-0000-4000-8000-000000000006', 'Burr grinder', 14900),
  ('10000000-0000-4000-8000-000000000007', 'Tamper', 1200),
  ('10000000-0000-4000-8000-000000000008', 'Milk pitcher', 4500),
  ('10000000-0000-4000-8000-000000000009', 'AeroPress', 3900),
  ('10000000-0000-4000-8000-00000000000a', 'Ceramic mug', 1800),
  ('10000000-0000-4000-8000-00000000000b', 'Drip filter pack', 900),
  ('10000000-0000-4000-8000-00000000000c', 'Portafilter basket', 2200);

INSERT INTO users (id, owned_namespace_id) VALUES
  ('a8ebbc1b-1a3a-5ee7-9bc6-58d46377ae4d', 'd9ae5e24-28b3-5372-b814-8350bea1672a'),
  ('f7d8be13-2a72-5104-bd02-7a5964737a91', 'aedb36a9-6bd8-50ff-bc75-61e45ef1147a'),
  ('515e93c6-3782-59db-96be-ad5b8cf872a5', 'd08c40ae-e42b-5c77-b26c-f853cd6a05f4'),
  ('80370ebb-d9b5-5f12-a3fb-db3631157840', 'fa5f55f4-38dc-5fb8-8299-4dc2196f27bc');
INSERT INTO profiles (user_id, login_name) VALUES
  ('f7d8be13-2a72-5104-bd02-7a5964737a91', 'alice'),
  ('515e93c6-3782-59db-96be-ad5b8cf872a5', 'bob'),
  ('80370ebb-d9b5-5f12-a3fb-db3631157840', 'carol');
INSERT INTO organizations (namespace_id, id, created_by_id) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'a8ebbc1b-1a3a-5ee7-9bc6-58d46377ae4d');
INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'organization', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b');
INSERT INTO memberships (organization_namespace_id, organization_id, user_id, state) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'a8ebbc1b-1a3a-5ee7-9bc6-58d46377ae4d', 'active'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'active'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', '515e93c6-3782-59db-96be-ad5b8cf872a5', 'active'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', '80370ebb-d9b5-5f12-a3fb-db3631157840', 'active');
INSERT INTO teams (namespace_id, id, organization_namespace_id, organization_id) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '745d1e10-c4b6-5224-a422-e8137310683a', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '944ec2a8-6ce4-55ae-9de4-e8b1962d0b80', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b');
INSERT INTO team_names (team_namespace_id, team_id, name) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '745d1e10-c4b6-5224-a422-e8137310683a', 'T1'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '944ec2a8-6ce4-55ae-9de4-e8b1962d0b80', 'T2');
INSERT INTO team_members (team_namespace_id, team_id, organization_namespace_id, organization_id, user_id, team_role) VALUES
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '745d1e10-c4b6-5224-a422-e8137310683a', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'member'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '745d1e10-c4b6-5224-a422-e8137310683a', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', '515e93c6-3782-59db-96be-ad5b8cf872a5', 'member'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '944ec2a8-6ce4-55ae-9de4-e8b1962d0b80', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'member'),
  ('d9ae5e24-28b3-5372-b814-8350bea1672a', '944ec2a8-6ce4-55ae-9de4-e8b1962d0b80', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', '515e93c6-3782-59db-96be-ad5b8cf872a5', 'member');
INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, parent_namespace_id, parent_id, parent_kind)
  SELECT owned_namespace_id, id, 'project', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', 'organization'
  FROM users;
INSERT INTO user_grants (resource_namespace_id, resource_id, resource_kind, organization_namespace_id, organization_id, user_id, role)
  SELECT owned_namespace_id, id, 'project', 'd9ae5e24-28b3-5372-b814-8350bea1672a', '74fa3db2-989c-5af1-a656-246bf15ce94b', id, 'admin'
  FROM users;
-- Each team writes its photos into the project at the team's own key.
INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, parent_namespace_id, parent_id, parent_kind)
  SELECT namespace_id, id, 'project', organization_namespace_id, organization_id, organization_namespace_id, organization_id, 'organization'
  FROM teams;
INSERT INTO grants (resource_namespace_id, resource_id, resource_kind, organization_namespace_id, organization_id, grantee_namespace_id, grantee_id, grantee_kind, role)
  SELECT namespace_id, id, 'project', organization_namespace_id, organization_id, namespace_id, id, 'team', 'writer'
  FROM teams;
COMMIT;
