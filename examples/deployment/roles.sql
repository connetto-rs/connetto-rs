-- Apply after `schema.sql`.

-- The non-owner role the connetto-server logs in as, named by
-- CONNETTO_READER_URL and CONNETTO_READER_ROLE. It holds no table of its own
-- and switches to the caller's kind for every caller statement.
CREATE ROLE connetto_reader LOGIN PASSWORD 'connetto_reader';
GRANT USAGE ON SCHEMA public TO connetto_reader;

-- Core defines the caller roles.
GRANT anon, authenticated, bot_installation, bot, delegated TO connetto_reader
    WITH INHERIT FALSE, SET TRUE;
GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;

-- The demo's tables, which anonymous and signed-in callers reach alike, the
-- policies telling them apart. The bot kinds reach them from R99 on.
GRANT SELECT, INSERT, UPDATE, DELETE ON orders, order_lines TO anon, authenticated;
-- Photo rows travel the same path as the orders, and the demo write path
-- inserts them as the caller's kind, so the writer grant sits with the others.
GRANT SELECT, INSERT, UPDATE, DELETE ON photos TO anon, authenticated;
-- The catalogue carries no policy of its own, so the read is public. The
-- writer grants stay off it, because the demo never writes its rows.
GRANT SELECT ON products TO anon, authenticated;

-- Team labels and account names are written by the deployment.
GRANT SELECT ON team_names, profiles TO anon, authenticated;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON team_names, profiles
    FROM PUBLIC, connetto_reader, anon, authenticated, bot_installation, bot, delegated;
GRANT SELECT, INSERT, UPDATE, DELETE ON team_notes TO anon, authenticated;
