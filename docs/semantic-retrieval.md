# Local semantic retrieval experiment

Lexical retrieval remains the default. Callers can opt in through
`Store::retrieve_context_with_semantics` and supply a trusted `LocalEmbedder`.
The built-in `DistributionalEmbedder` learns word vectors from neighboring
words in local examples. It uses 256 hashed context features per word and
pools known words to represent a query or excerpt. A query without a
representation uses the lexical ranking. Exact identifiers and structured
signals still use the existing lexical and metadata scores.

The experiment embeds a prefix of up to 320 characters per authorized
document and compares normalized vectors in a flat index. Cosine similarity
of at least 0.45 adds a rounded boost of up to eight points to the existing
score. The same retrieval query applies deduplication, source-kind diversity,
excerpt byte budget, and result count. A semantic-only result carries the
exact source prefix and its citation.

## Offline evaluation

Run the paired evaluation from the repository root.

```sh
cargo test -p arma-store --locked --test semantic compares_local_hybrid_and_lexical_on_held_out_queries -- --nocapture
```

Both paths use the same 15 documents, 15 labeled queries, result limit of
three, and 384-byte excerpt budget. Two queries have no relevant document.
The local model is trained on 30 separate example sentences. The test prints
the exact source ranking for each query and checks the aggregate counts.

| Metric | Lexical | Hybrid |
| --- | ---: | ---: |
| Precision across returned hits | 10/11 (90.9%) | 15/23 (65.2%) |
| Recall among the top three | 10/15 (66.7%) | 15/15 (100%) |
| Mean reciprocal rank on 13 answerable queries | 0.615 | 0.962 |
| No-answer queries with at least one hit | 0/2 | 1/2 |

The hybrid run recovered paraphrases such as “validate digest” and retained
the tested identifier and Unicode lookups. It also retrieved a worker
deadline for “job duration dashboard” and placed encryption ahead of the
intended restore procedure for “recover snapshot.” The examples and
evaluation use the same engineering vocabulary. These results describe the
curated corpus, and the lower precision and added indexing work support
keeping hybrid retrieval opt-in.

## Privacy and cost

The built-in model runs inside the Rust process using caller-supplied
training examples. It needs no credentials, model download, network
request, paid inference, or new runtime dependency. There is no embedding
spend for either mode. Custom embedders receive raw query text and granted
document excerpts, so callers must choose implementations they trust to
process that data locally.

Each hybrid call starts with the project's existing collection grants.
The index lives in memory for that call, and ranking reads the same SQLite
snapshot as the excerpt scan. Subsequent calls see collection withdrawals
and replacements. The implementation writes no vectors to project state
and introduces no migration.

The local cost is CPU for embedding the query and each granted nonempty
excerpt, plus a linear cosine scan. The index allows up to 4,096 excerpts and
512 float coordinates per vector, or at most 8 MiB of vector payload before
allocation overhead. Larger grant sets return an explicit limit error.
Training accepts up to 512 examples of 512 bytes and uses up to 32 filtered
tokens per example.
