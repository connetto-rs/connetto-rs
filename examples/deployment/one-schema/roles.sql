CREATE ROLE connetto_reader LOGIN;
GRANT USAGE ON SCHEMA public TO connetto_reader;
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE bot_installation NOLOGIN;
CREATE ROLE bot NOLOGIN;
CREATE ROLE delegated NOLOGIN;
CREATE ROLE connetto_sync_service NOLOGIN;
CREATE ROLE account_service NOLOGIN;
CREATE ROLE enrolment_service NOLOGIN;
CREATE ROLE account_auditor NOLOGIN;
CREATE ROLE abuse_service NOLOGIN;
CREATE ROLE identity_writer NOLOGIN;
GRANT anon, authenticated, bot_installation, bot, delegated TO connetto_reader
    WITH INHERIT FALSE, SET TRUE;
GRANT connetto_sync_service, account_service, enrolment_service, account_auditor,
    abuse_service, identity_writer TO connetto_reader WITH INHERIT FALSE, SET TRUE;
GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;
GRANT SELECT, INSERT ON actions TO anon, authenticated, bot_installation, bot, delegated;
GRANT SELECT, INSERT, UPDATE, DELETE ON coded TO authenticated;
GRANT SELECT (id, slug) ON coded TO anon, bot_installation;
GRANT INSERT ON coded TO bot_installation;
GRANT SELECT ON coded TO bot;
