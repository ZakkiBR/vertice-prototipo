CREATE TABLE IF NOT EXISTS privacy_retention_policies (
  category TEXT PRIMARY KEY,
  retention_months INTEGER,
  basis TEXT NOT NULL DEFAULT 'manual',
  enabled INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL,
  updated_by_id TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS preservation_holds (
  id TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  record_label TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by_id TEXT NOT NULL,
  released_at TEXT,
  released_by_id TEXT,
  release_note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_preservation_holds_active
  ON preservation_holds(entity_type, entity_id, released_at);
