CREATE TABLE IF NOT EXISTS google_calendar_oauth_states (
  state_hash TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS google_calendar_oauth_expiry_idx ON google_calendar_oauth_states(expires_at);

CREATE TABLE IF NOT EXISTS google_calendar_connections (
  user_id TEXT PRIMARY KEY,
  refresh_token_encrypted TEXT NOT NULL,
  sync_token TEXT,
  connected_at TEXT NOT NULL,
  last_synced_at TEXT,
  last_sync_count INTEGER NOT NULL DEFAULT 0,
  last_sync_error TEXT
);

CREATE TABLE IF NOT EXISTS google_calendar_events (
  user_id TEXT NOT NULL,
  calendar_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  start_value TEXT NOT NULL,
  end_value TEXT NOT NULL,
  time_zone TEXT NOT NULL DEFAULT '',
  all_day INTEGER NOT NULL DEFAULT 0,
  visibility TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'confirmed',
  html_link TEXT NOT NULL DEFAULT '',
  event_updated TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (user_id, calendar_id, event_id)
);
CREATE INDEX IF NOT EXISTS google_calendar_events_start_idx ON google_calendar_events(user_id, start_value);
