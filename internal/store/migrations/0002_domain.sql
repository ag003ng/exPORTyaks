-- +goose Up
CREATE TABLE categories (
  slug TEXT PRIMARY KEY,
  name TEXT NOT NULL
) STRICT;

CREATE TABLE destinations (
  id            TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  lat           REAL NOT NULL CHECK (lat BETWEEN -90 AND 90),
  lon           REAL NOT NULL CHECK (lon BETWEEN -180 AND 180),
  category      TEXT NOT NULL REFERENCES categories(slug),
  region        TEXT NOT NULL,
  summary       TEXT NOT NULL,
  description   TEXT NOT NULL,
  image_url     TEXT,
  opening_hours TEXT,
  ticket_info   TEXT,
  updated_at    TEXT NOT NULL
) STRICT;
CREATE INDEX destinations_geo ON destinations(lat, lon);
CREATE INDEX destinations_cat ON destinations(category);

CREATE TABLE stories (
  id             TEXT PRIMARY KEY,
  destination_id TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
  title          TEXT NOT NULL,
  body           TEXT NOT NULL,
  language       TEXT NOT NULL DEFAULT 'id',
  updated_at     TEXT NOT NULL
) STRICT;
CREATE INDEX stories_dest ON stories(destination_id);

CREATE TABLE reviews (
  id             TEXT PRIMARY KEY,
  user_sub       TEXT NOT NULL,
  author_name    TEXT NOT NULL,
  destination_id TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
  rating         INTEGER NOT NULL CHECK (rating BETWEEN 1 AND 5),
  body           TEXT NOT NULL DEFAULT '' CHECK (length(body) <= 4000),
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL,
  UNIQUE (user_sub, destination_id)
) STRICT;
CREATE INDEX reviews_dest ON reviews(destination_id, created_at);
CREATE INDEX reviews_user ON reviews(user_sub);

-- +goose Down
DROP TABLE reviews;
DROP TABLE stories;
DROP TABLE destinations;
DROP TABLE categories;
