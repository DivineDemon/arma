CREATE TABLE search_retrieval_metadata (
    document_rowid INTEGER PRIMARY KEY,
    collection TEXT NOT NULL REFERENCES search_collections(name),
    task_tags TEXT NOT NULL,
    dependencies TEXT NOT NULL,
    evidence_links TEXT NOT NULL,
    authority INTEGER NOT NULL CHECK (authority BETWEEN 0 AND 2),
    updated_at INTEGER
) STRICT;

CREATE INDEX search_retrieval_collection ON search_retrieval_metadata(collection);
