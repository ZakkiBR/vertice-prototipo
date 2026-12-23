ALTER TABLE privacy_requests ADD COLUMN identity_verified INTEGER NOT NULL DEFAULT 0;
ALTER TABLE privacy_requests ADD COLUMN identity_verified_at TEXT NOT NULL DEFAULT '';
ALTER TABLE privacy_requests ADD COLUMN identity_verified_by_id TEXT NOT NULL DEFAULT '';
