CREATE POLICY coded_read ON coded FOR SELECT
    TO anon, authenticated, bot_installation, delegated USING (true);
CREATE POLICY coded_read_public ON coded FOR SELECT TO bot USING (slug = 'public');
CREATE POLICY coded_insert ON coded FOR INSERT
    TO authenticated, bot_installation WITH CHECK (true);
