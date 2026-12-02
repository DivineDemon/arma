use std::collections::HashSet;

use arma_domain::{EventPayload, ModelDescriptor, RunEvent};
use rusqlite::{Transaction, params};

use crate::{Store, StoreError, projections::replay};

impl Store {
    /// Rebuild account, model, observation, reservation and catalog projections.
    pub fn rebuild_account_projections(&mut self) -> Result<(), StoreError> {
        let tx = crate::locking::begin_write(&mut self.connection)?;
        tx.execute_batch(
            "DELETE FROM catalog_snapshots; DELETE FROM reservations;
             DELETE FROM quota_observations; DELETE FROM usage_observations;
             DELETE FROM models; DELETE FROM provider_accounts;",
        )?;
        replay(&tx, apply)?;
        tx.commit()?;
        Ok(())
    }
}

pub(crate) fn apply(tx: &Transaction<'_>, event: &RunEvent) -> Result<(), StoreError> {
    match &event.payload {
        EventPayload::AccountRecorded(account) => {
            let changed = tx.execute(
                "INSERT INTO provider_accounts VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id) DO UPDATE SET account_json = excluded.account_json
                 WHERE provider_accounts.provider_id = excluded.provider_id",
                params![
                    account.id.to_string(),
                    account.provider_id.0,
                    serde_json::to_string(account)?
                ],
            )?;
            if changed == 0 {
                return Err(StoreError::InvalidEventField("account provider"));
            }
        }
        EventPayload::ModelRecorded(model) => record_model(tx, model)?,
        EventPayload::UsageObserved(usage) => {
            tx.execute(
                "INSERT INTO usage_observations VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.id.to_string(),
                    usage.route.account_id.to_string(),
                    usage.route.provider_id.0,
                    usage.route.model_id.0,
                    serde_json::to_string(usage)?
                ],
            )?;
        }
        EventPayload::QuotaObserved(quota) => {
            tx.execute(
                "INSERT INTO quota_observations VALUES (?1, ?2, ?3, ?4)",
                params![
                    event.id.to_string(),
                    quota.account_id.to_string(),
                    quota.bucket,
                    serde_json::to_string(quota)?
                ],
            )?;
        }
        EventPayload::ReservationRecorded(reservation) => {
            let changed = tx.execute(
                "INSERT INTO reservations VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(reservation_id) DO UPDATE SET reservation_json = excluded.reservation_json
                 WHERE reservations.account_id = excluded.account_id AND reservations.bucket = excluded.bucket",
                params![reservation.id.to_string(), reservation.account_id.to_string(),
                    reservation.bucket, serde_json::to_string(reservation)?],
            )?;
            if changed == 0 {
                return Err(StoreError::InvalidEventField("reservation scope"));
            }
        }
        EventPayload::CatalogRecorded(catalog) => {
            let mut models = HashSet::new();
            for model in &catalog.models {
                if model.route.account_id != catalog.account_id
                    || model.route.provider_id != catalog.provider_id
                    || !models.insert(&model.route.model_id)
                {
                    return Err(StoreError::InvalidEventField("catalog model route"));
                }
                record_model(tx, model)?;
            }
            tx.execute(
                "INSERT INTO catalog_snapshots VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.id.to_string(),
                    catalog.account_id.to_string(),
                    catalog.provider_id.0,
                    event.occurred_at.unix_millis(),
                    serde_json::to_string(catalog)?
                ],
            )?;
        }
        _ => {}
    }
    Ok(())
}

fn record_model(tx: &Transaction<'_>, model: &ModelDescriptor) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO models VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(account_id, model_id) DO UPDATE SET
             provider_id = excluded.provider_id, descriptor_json = excluded.descriptor_json",
        params![
            model.route.account_id.to_string(),
            model.route.provider_id.0,
            model.route.model_id.0,
            serde_json::to_string(model)?
        ],
    )?;
    Ok(())
}
