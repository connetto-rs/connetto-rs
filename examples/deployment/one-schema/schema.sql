-- connetto:major 1
CREATE TABLE actions (id BIGINT PRIMARY KEY);

CREATE TABLE coded (
    id BIGINT PRIMARY KEY,
    code TEXT,
    slug TEXT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (code)
);

ALTER TABLE coded ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION derive_coded() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO coded (id, code, slug) VALUES (NEW.id + 100, 'derived', 'public');
    RETURN NEW;
END $$;

CREATE TRIGGER actions_derive AFTER INSERT ON actions
FOR EACH ROW EXECUTE FUNCTION derive_coded();
