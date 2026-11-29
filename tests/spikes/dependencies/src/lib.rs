#[cfg(test)]
mod tests {
    use clap::Parser;
    use proptest::prelude::*;
    use rusqlite::{Connection, Result};
    use serde::{Deserialize, Serialize};
    use sha2::{Digest, Sha256};
    use tokio::process::Command;
    use uuid::Uuid;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug, Parser)]
    struct Cli {
        #[arg(long)]
        text: String,
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Record {
        id: Uuid,
        text: String,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("empty input")]
    struct EmptyInput;

    fn record_from_input(text: String) -> Result<Record, EmptyInput> {
        if text.is_empty() {
            return Err(EmptyInput);
        }
        Ok(Record {
            id: Uuid::new_v4(),
            text,
        })
    }

    proptest! {
        #[test]
        fn round_trip(text in ".{1,64}") {
            let record = record_from_input(text).unwrap();
            let encoded = serde_json::to_vec(&record).unwrap();
            let decoded = serde_json::from_slice::<Record>(&encoded).unwrap();
            prop_assert_eq!(record, decoded);
        }
    }

    #[test]
    fn project_files_and_cli() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".ignore"), "secret.txt\n").unwrap();
        std::fs::write(project.path().join("secret.txt"), "synthetic secret").unwrap();
        std::fs::write(project.path().join("input.txt"), "evidence").unwrap();
        let files: Vec<_> = ignore::Walk::new(project.path())
            .map(|entry| entry.unwrap().file_name().to_owned())
            .collect();
        assert!(files.iter().any(|name| name == "input.txt"));
        assert!(!files.iter().any(|name| name == "secret.txt"));

        let cli = Cli::try_parse_from(["spike", "--text", "evidence"]).unwrap();
        let record = record_from_input(cli.text).unwrap();
        let digest = Sha256::digest(record.text.as_bytes());
        assert_eq!(
            &digest[..],
            &[
                0xee, 0x82, 0x50, 0xfb, 0x76, 0xe0, 0x94, 0xb3, 0x4b, 0x47, 0x1f, 0x13, 0xa7, 0x3d,
                0xbb, 0xe5, 0x1d, 0x1a, 0xe1, 0x42, 0xe9, 0xdf, 0x59, 0xd7, 0xc0, 0xd3, 0x1e, 0xc2,
                0x0f, 0x0a, 0x0a, 0x8e
            ]
        );
        assert!(record_from_input(String::new()).is_err());
        tracing::info!(id = %record.id, "record ready");
    }

    #[test]
    fn bundled_sqlite_wal_rollback_and_fts() -> Result<()> {
        let directory = tempfile::tempdir().unwrap();
        let mut db = Connection::open(directory.path().join("journal.db"))?;
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        assert_eq!(mode, "wal");
        db.execute_batch("CREATE VIRTUAL TABLE evidence USING fts5(body)")?;
        {
            let tx = db.transaction()?;
            tx.execute("INSERT INTO evidence VALUES ('discarded text')", [])?;
            tx.rollback()?;
        }
        db.execute("INSERT INTO evidence VALUES ('verified evidence')", [])?;
        let hits: i64 = db.query_row(
            "SELECT count(*) FROM evidence WHERE evidence MATCH ?1",
            ["verified"],
            |row| row.get(0),
        )?;
        assert_eq!(hits, 1);
        let count: i64 = db.query_row("SELECT count(*) FROM evidence", [], |row| row.get(0))?;
        assert_eq!(count, 1);
        Ok(())
    }

    #[tokio::test]
    async fn subprocess_and_loopback_response() {
        let git = Command::new("git").arg("--version").output().await.unwrap();
        assert!(git.status.success());
        assert!(git.stdout.starts_with(b"git version "));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/events"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("data: {\"status\":\"ok\"}\n\n", "text/event-stream"),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut response = client
            .get(format!("{}/events", server.uri()))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.unwrap() {
            body.extend_from_slice(&chunk);
        }
        assert_eq!(body, b"data: {\"status\":\"ok\"}\n\n");
    }
}
