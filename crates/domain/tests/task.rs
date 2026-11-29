use arma_domain::{SchemaVersion, TaskDependency, TaskRecords, TaskReferenceError};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/task-records-v1.json");

fn fixture() -> TaskRecords {
    serde_json::from_str(FIXTURE).unwrap()
}

#[test]
fn v1_fixture_round_trips_with_nested_work_and_session_lineage() {
    let records = fixture();
    records.validate_references().unwrap();
    assert_eq!(records.schema_version, SchemaVersion::V1);
    assert_eq!(
        records.work_units[1].parent_id,
        Some(records.work_units[0].id)
    );
    assert_eq!(
        records.sessions[1].predecessor_id,
        Some(records.sessions[0].id)
    );
    for (attempt, session) in records.attempts.iter().zip(&records.sessions) {
        assert_eq!(attempt.session_id, Some(session.id));
        assert_eq!(attempt.work_unit_id, records.work_units[1].id);
    }
    assert_eq!(
        serde_json::to_value(records).unwrap(),
        serde_json::from_str::<Value>(FIXTURE).unwrap()
    );
}

#[test]
fn decoded_reference_with_missing_target_is_rejected() {
    let mut json: Value = serde_json::from_str(FIXTURE).unwrap();
    json["sessions"].as_array_mut().unwrap().remove(0);
    let records: TaskRecords = serde_json::from_value(json).unwrap();
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::UnknownSession(
            records.sessions[0].predecessor_id.unwrap()
        ))
    );
}

#[test]
fn references_cannot_cross_owners() {
    let mut records = fixture();
    records.attempts[0].work_unit_id = records.work_units[0].id;
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::SessionWorkUnitMismatch(
            records.sessions[0].id
        ))
    );

    let mut records = fixture();
    records.work_units[0].root_task_id = "00000000-0000-4000-8000-000000000099".parse().unwrap();
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::UnknownRootTask(
            records.work_units[0].root_task_id
        ))
    );
}

#[test]
fn cyclic_and_duplicate_references_are_rejected() {
    let mut records = fixture();
    records.work_units[0].parent_id = Some(records.work_units[1].id);
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::ParentCycle)
    );

    let mut records = fixture();
    records.sessions[0].predecessor_id = Some(records.sessions[1].id);
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::SessionCycle)
    );

    let mut records = fixture();
    let dependency = records.dependencies[0];
    records.dependencies.push(dependency);
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::DuplicateDependency(
            dependency.work_unit_id,
            dependency.prerequisite_id
        ))
    );
    records.dependencies[1] = TaskDependency {
        work_unit_id: dependency.prerequisite_id,
        prerequisite_id: dependency.work_unit_id,
    };
    assert_eq!(
        records.validate_references(),
        Err(TaskReferenceError::DependencyCycle)
    );
}
