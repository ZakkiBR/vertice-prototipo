CREATE TABLE IF NOT EXISTS privacy_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL DEFAULT '',
  subject_name TEXT NOT NULL,
  subject_email TEXT NOT NULL DEFAULT '',
  request_type TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Recebida',
  received_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  requested_by_id TEXT NOT NULL,
  resolution_note TEXT NOT NULL DEFAULT '',
  history_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS privacy_requests_status_idx ON privacy_requests(status, received_at DESC);
CREATE INDEX IF NOT EXISTS privacy_requests_client_idx ON privacy_requests(client_id, received_at DESC);
