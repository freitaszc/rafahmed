CREATE TABLE rafah_portal.site_contact(ticket integer PRIMARY KEY REFERENCES rafah_portal.ticket(id), fingerprint text UNIQUE NOT NULL, payload text NOT NULL);
ALTER TABLE rafah_portal.site_contact ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON rafah_portal.site_contact FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT ON rafah_portal.site_contact TO rafah_portal_app;
CREATE POLICY contact_read ON rafah_portal.site_contact FOR SELECT TO rafah_portal_app USING (true);
CREATE POLICY contact_add ON rafah_portal.site_contact FOR INSERT TO rafah_portal_app WITH CHECK (true);
