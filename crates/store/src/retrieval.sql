-- Cap lexical frequency and boost exact links. Authority and age only
-- affect candidates with at least one relevance signal.
WITH lexical AS MATERIALIZED (
    SELECT rowid, snippet(search_documents, 4, '', '', '', 32) AS excerpt,
           (length(highlight(search_documents, 4, ?2, ?2)) - length(body)) / 2 AS matches
    FROM search_documents
    WHERE search_documents MATCH coalesce(?1, '""')
      AND collection IN (SELECT value FROM json_each(?3))
),
semantic AS MATERIALIZED (
    SELECT json_extract(value, '$[0]') AS rowid, json_extract(value, '$[1]') AS boost
    FROM json_each(?9)
),
signals AS MATERIALIZED (
    SELECT doc.kind, doc.source, doc.revision, doc.collection,
           coalesce(lexical.excerpt, substr(doc.body, 1, 320)) AS excerpt,
           coalesce(lexical.matches, 0) AS matches,
           coalesce(semantic.boost, 0) AS semantic_boost,
           EXISTS(SELECT 1 FROM json_each(meta.task_tags)
                  WHERE value IN (SELECT value FROM json_each(?4))) AS tag_match,
           EXISTS(SELECT 1 FROM json_each(meta.dependencies)
                  WHERE value IN (SELECT value FROM json_each(?5))) AS dependency_match,
           EXISTS(SELECT 1 FROM json_each(meta.evidence_links)
                  WHERE value IN (SELECT value FROM json_each(?6))) AS evidence_match,
           coalesce(meta.authority, 0) AS authority,
           CASE
               WHEN meta.updated_at BETWEEN max(0, ?7 - 604800) AND ?7 THEN 2
               WHEN meta.updated_at BETWEEN max(0, ?7 - 2592000) AND ?7 THEN 1
               ELSE 0
           END AS recency
    FROM search_documents AS doc
    LEFT JOIN lexical ON lexical.rowid = doc.rowid
    LEFT JOIN semantic ON semantic.rowid = doc.rowid
    LEFT JOIN search_retrieval_metadata AS meta ON meta.document_rowid = doc.rowid
    WHERE doc.collection IN (SELECT value FROM json_each(?3))
),
ranked AS (
    SELECT *,
           2 * min(matches, 5) + 5 * tag_match + 7 * dependency_match
           + 9 * evidence_match + 2 * authority + recency + semantic_boost AS relevance
    FROM signals
    WHERE (matches > 0 OR tag_match OR dependency_match OR evidence_match OR semantic_boost > 0)
      AND length(CAST(excerpt AS BLOB)) BETWEEN 1 AND ?8
),
unique_sources AS (
    SELECT *,
           row_number() OVER (
               PARTITION BY kind, source, revision
               ORDER BY relevance DESC, collection
           ) AS source_rank
    FROM ranked
),
unique_excerpts AS (
    SELECT *,
           row_number() OVER (
               PARTITION BY excerpt
               ORDER BY relevance DESC, kind, source, revision, collection
           ) AS excerpt_rank
    FROM unique_sources
    WHERE source_rank = 1
)
SELECT kind, source, revision, collection, excerpt, matches, relevance
FROM unique_excerpts
WHERE excerpt_rank = 1
ORDER BY relevance DESC, kind, source, revision, collection
LIMIT 500
