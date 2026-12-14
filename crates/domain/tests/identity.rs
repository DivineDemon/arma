use std::{collections::HashSet, fmt::Debug};

use arma_domain::{
    AdjudicationId, AgentId, AgentMessageId, AttemptId, ClaimId, ClaimVersionId, CommandId,
    ConflictId, CorrelationId, EventId, ProjectId, RootTaskId, SchemaVersion, SessionId,
    UtcTimestamp, WorkUnitId,
};
use serde::{Serialize, de::DeserializeOwned};

fn round_trip<T: Serialize + DeserializeOwned + PartialEq + Debug>(value: T) {
    let json = serde_json::to_string(&value).unwrap();
    assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value);
}

#[test]
fn identity_values_round_trip() {
    round_trip(ProjectId::generate());
    round_trip(AgentId::generate());
    round_trip(AgentMessageId::generate());
    round_trip(ClaimId::generate());
    round_trip(ClaimVersionId::generate());
    round_trip(ConflictId::generate());
    round_trip(AdjudicationId::generate());
    round_trip(RootTaskId::generate());
    round_trip(WorkUnitId::generate());
    round_trip(AttemptId::generate());
    round_trip(SessionId::generate());
    round_trip(CommandId::generate());
    round_trip(EventId::generate());
    round_trip(CorrelationId::generate());
    round_trip(UtcTimestamp::from_unix_millis(-1));
    round_trip(UtcTimestamp::from_unix_millis(1_700_000_000_123));
    round_trip(SchemaVersion::V1);
}

#[test]
fn generated_ids_are_unique_in_sample() {
    let ids: HashSet<_> = (0..10_000).map(|_| RootTaskId::generate()).collect();
    assert_eq!(ids.len(), 10_000);
    for id in ids {
        assert_eq!(id.to_string().parse::<RootTaskId>().unwrap(), id);
    }
}

#[test]
fn invalid_wire_values_are_rejected() {
    assert!(serde_json::from_str::<ProjectId>(r#""invalid""#).is_err());
    assert!(serde_json::from_str::<SchemaVersion>("0").is_err());
    assert!(serde_json::from_str::<UtcTimestamp>("1.25").is_err());
}
