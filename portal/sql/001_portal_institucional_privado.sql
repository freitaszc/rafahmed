-- Supabase: executar em transação única no projeto exclusivo do portal.
CREATE SCHEMA IF NOT EXISTS rafah_portal; SET LOCAL search_path TO rafah_portal;
CREATE SCHEMA IF NOT EXISTS rafah_portal;

CREATE TABLE IF NOT EXISTS org(id SERIAL PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS account(id SERIAL PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,
 password TEXT NOT NULL,role TEXT NOT NULL,org INTEGER REFERENCES org,active INTEGER DEFAULT 1,version INTEGER DEFAULT 1,
 CHECK((role IN ('member','manager') AND org IS NOT NULL) OR (role IN ('admin','staff') AND org IS NULL)));
CREATE TABLE IF NOT EXISTS invite(hash TEXT PRIMARY KEY,email TEXT,org INTEGER REFERENCES org,role TEXT,
 creator INTEGER REFERENCES account,version INTEGER,expires INTEGER);
CREATE TABLE IF NOT EXISTS ticket(id SERIAL PRIMARY KEY,owner INTEGER REFERENCES account,org INTEGER REFERENCES org,
 kind TEXT,service TEXT,state TEXT DEFAULT 'Recebido',staff INTEGER REFERENCES account,slot TEXT,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE UNIQUE INDEX IF NOT EXISTS staff_time ON ticket(staff,slot) WHERE state='Agendado';
CREATE UNIQUE INDEX IF NOT EXISTS person_time ON ticket(owner,slot) WHERE state='Agendado' AND kind='individual';
CREATE TABLE IF NOT EXISTS history(id SERIAL PRIMARY KEY,actor INTEGER,event TEXT,org INTEGER,target INTEGER,created TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS outbox(ticket INTEGER PRIMARY KEY REFERENCES ticket,sent TEXT);
;CREATE TABLE IF NOT EXISTS booking(
 ticket INTEGER NOT NULL REFERENCES ticket,
 staff INTEGER NOT NULL REFERENCES account,
 minutes INTEGER NOT NULL CHECK(minutes BETWEEN 5 AND 480),
 PRIMARY KEY(ticket,staff));CREATE TABLE IF NOT EXISTS directory_link(
 org INTEGER PRIMARY KEY REFERENCES org(id), company INTEGER NOT NULL UNIQUE,
 created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE UNIQUE INDEX IF NOT EXISTS org_lower ON org(lower(name));
REVOKE ALL ON SCHEMA rafah_portal FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON ALL TABLES IN SCHEMA rafah_portal FROM PUBLIC, anon, authenticated, service_role;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA rafah_portal FROM PUBLIC, anon, authenticated, service_role;
ALTER TABLE rafah_portal.org ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.account ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.invite ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.ticket ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.booking ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.history ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE rafah_portal.directory_link ENABLE ROW LEVEL SECURITY;
