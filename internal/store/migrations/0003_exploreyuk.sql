-- +goose Up
ALTER TABLE destinations ADD COLUMN address TEXT;
ALTER TABLE destinations ADD COLUMN is_featured INTEGER NOT NULL DEFAULT 0 CHECK (is_featured IN (0,1));
ALTER TABLE destinations ADD COLUMN featured_tag TEXT;
CREATE INDEX destinations_region ON destinations(region);

CREATE TABLE destination_images (
  destination_id TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
  position       INTEGER NOT NULL,
  url            TEXT NOT NULL,
  credit         TEXT,
  PRIMARY KEY (destination_id, position)
) STRICT;

CREATE TABLE quiz_results (
  id             TEXT PRIMARY KEY,
  user_sub       TEXT NOT NULL,
  destination_id TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
  score          INTEGER NOT NULL CHECK (score >= 0),
  total          INTEGER NOT NULL CHECK (total >= 1),
  attempt_ref    TEXT NOT NULL,
  taken_at       TEXT NOT NULL,
  CHECK (score <= total),
  UNIQUE (user_sub, attempt_ref)
) STRICT;

-- +goose Down
DROP TABLE quiz_results;
DROP TABLE destination_images;
DROP INDEX destinations_region;
ALTER TABLE destinations DROP COLUMN featured_tag;
ALTER TABLE destinations DROP COLUMN is_featured;
ALTER TABLE destinations DROP COLUMN address;
