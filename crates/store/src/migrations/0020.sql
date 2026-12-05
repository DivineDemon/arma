CREATE TABLE search_collections (
    name TEXT PRIMARY KEY,
    generation INTEGER NOT NULL,
    deleted INTEGER NOT NULL CHECK (deleted IN (0, 1))
) STRICT;

CREATE VIRTUAL TABLE search_documents USING fts5(
    collection UNINDEXED, source UNINDEXED, kind UNINDEXED, revision UNINDEXED, body,
    tokenize = 'unicode61 remove_diacritics 0'
);
