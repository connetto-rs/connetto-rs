GRANT SELECT ON auth_events TO connetto_reader;
GRANT connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO connetto_reader WITH INHERIT FALSE, SET TRUE;
