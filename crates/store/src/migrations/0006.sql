CREATE TABLE artifact_metadata (
    digest BLOB NOT NULL CHECK(length(digest) = 32),
    byte_length BLOB NOT NULL CHECK(length(byte_length) = 8),
    media_type TEXT NOT NULL,
    provenance_json TEXT NOT NULL CHECK(json_valid(provenance_json)),
    PRIMARY KEY (digest, media_type, provenance_json)
) STRICT, WITHOUT ROWID;
