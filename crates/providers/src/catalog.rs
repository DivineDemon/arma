use std::time::{SystemTime, UNIX_EPOCH};

use arma_domain::{EvidenceSource, Provenance, UtcTimestamp};

pub(crate) fn reported_catalog(method: &str) -> Option<Provenance> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let millis = i64::try_from(elapsed.as_millis()).ok()?;
    Some(Provenance {
        source: EvidenceSource::ProviderReported,
        method: method.into(),
        observed_at: UtcTimestamp::from_unix_millis(millis),
    })
}
