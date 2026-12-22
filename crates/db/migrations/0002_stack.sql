-- M2: detected stack and stack pack, written when a scan finishes.
-- Shape: {"items": [{"kind": "framework", "name": "Vite"}], "pack": "Lovable + Supabase"}
alter table scans add column stack jsonb;
