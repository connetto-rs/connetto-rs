-- Apply connetto-schema core and layer, this file, connetto_file_server::DEPLOYMENT_DDL,
-- roles.sql, content.sql, policies.sql, then seed.sql.
-- The application schema major R31 routes and refuses connections by.
-- connetto:major 2
CREATE TABLE orders (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), owner_id UUID NOT NULL, quantity BIGINT NOT NULL CHECK (quantity >= 0), created_at TIMESTAMPTZ NOT NULL DEFAULT now());

-- The lines of an order, keyed by the order and the line number together. It is
-- the one table here whose key spans two columns, and the translation below
-- splits it like any policy-bearing table, so its INSTEAD OF triggers match a
-- row on both key columns rather than one. owner_id repeats rather than being
-- read through the parent order, so the policy settles from the row itself,
-- which is what keeps the change path free of a round trip.
CREATE TABLE order_lines (order_id UUID NOT NULL REFERENCES orders(id), line_no INTEGER NOT NULL, owner_id UUID NOT NULL, quantity BIGINT NOT NULL CHECK (quantity >= 0), PRIMARY KEY (order_id, line_no));

-- Photo metadata and independent photo and thumbnail availability.
-- The nullable team key names the team whose members can read the photo.
CREATE TABLE photos (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), order_id UUID NOT NULL REFERENCES orders(id), owner_id UUID NOT NULL, content_id BYTEA NOT NULL, content_state TEXT, thumb_id BYTEA, team_namespace_id UUID, team_id UUID, thumb_state TEXT, CHECK ((team_namespace_id IS NULL) = (team_id IS NULL)), FOREIGN KEY (team_namespace_id, team_id) REFERENCES teams(namespace_id, id));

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
