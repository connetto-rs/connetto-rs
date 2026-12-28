-- Apply connetto-schema core and layer, this file, connetto_file_server::DEPLOYMENT_DDL,
-- roles.sql, content.sql, policies.sql, then seed.sql.
-- The application schema major R31 routes and refuses connections by.
-- connetto:major 4
CREATE TABLE orders (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), owner_id UUID NOT NULL, quantity BIGINT NOT NULL CHECK (quantity >= 0), created_at TIMESTAMPTZ NOT NULL DEFAULT now());

-- Order lines keyed by order and line number.
CREATE TABLE order_lines (order_id UUID NOT NULL REFERENCES orders(id), line_no INTEGER NOT NULL, owner_id UUID NOT NULL, quantity BIGINT NOT NULL CHECK (quantity >= 0), PRIMARY KEY (order_id, line_no));

-- Photo metadata and independent photo and thumbnail availability.
-- The nullable team key names the team whose members can read the photo.
CREATE TABLE photos (
  id UUID NOT NULL,
  namespace_id UUID NOT NULL,
  organization_namespace_id UUID NOT NULL,
  organization_id UUID NOT NULL,
  resource_kind authz.resource_kind NOT NULL GENERATED ALWAYS AS ('ownable'::authz.resource_kind) STORED,
  order_id UUID NOT NULL REFERENCES orders(id),
  owner_id UUID NOT NULL,
  content_id BYTEA NOT NULL,
  content_state TEXT,
  thumb_id BYTEA,
  team_namespace_id UUID,
  team_id UUID,
  thumb_state TEXT,
  PRIMARY KEY (namespace_id, id),
  CHECK ((team_namespace_id IS NULL) = (team_id IS NULL)),
  FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams(namespace_id, id),
  FOREIGN KEY (organization_namespace_id, organization_id, namespace_id, id, resource_kind)
    REFERENCES resources(organization_namespace_id, organization_id, namespace_id, id, kind) ON DELETE CASCADE
);

-- The catalogue the demo sells from. It has no policy of its own, so every
-- account reads every row, and it is read-only, since no grant on it admits a
-- write and no writer lists it.
CREATE TABLE products (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), name TEXT NOT NULL, price_cents BIGINT NOT NULL CHECK (price_cents >= 0));

-- Labels for the core teams shown by the demo.
CREATE TABLE team_names (
  team_namespace_id UUID NOT NULL,
  team_id UUID NOT NULL,
  name TEXT NOT NULL,
  PRIMARY KEY (team_namespace_id, team_id),
  FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams(namespace_id, id) ON DELETE CASCADE
);

-- A note any member of its team reads and writes.
CREATE TABLE team_notes (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), team_namespace_id UUID NOT NULL, team_id UUID NOT NULL, author_id UUID NOT NULL, body TEXT NOT NULL, FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams(namespace_id, id));

-- Login names written in the sign-in transaction.
CREATE TABLE profiles (
  user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  login_name TEXT NOT NULL CHECK (login_name <> '' AND length(login_name) <= 255)
);
