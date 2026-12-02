use arma_domain::{EventId, RunEvent};
use rusqlite::{Transaction, params};

use crate::{Store, StoreError, journal::read_event};

impl Store {
    /// Apply the next journal event to a named consumer and advance its durable
    /// cursor in the same transaction. Each name starts at the first event, and
    /// concurrent calls for the same name process events once in journal order.
    ///
    /// The handler must make its effects through the supplied transaction.
    /// External effects require their own idempotency protocol, using the
    /// event ID as a stable key. An error rolls back the handler and cursor.
    pub fn consume_next_event(
        &mut self,
        consumer: &str,
        apply: impl FnOnce(&Transaction<'_>, &RunEvent) -> Result<(), StoreError>,
    ) -> Result<Option<EventId>, StoreError> {
        if consumer.trim().is_empty() {
            return Err(StoreError::EmptyConsumerName);
        }
        let transaction = crate::locking::begin_write(&mut self.connection)?;
        let next = {
            let mut statement = transaction.prepare(
                "SELECT e.* FROM event_outbox AS o
                 JOIN journal_events AS e USING (journal_position)
                 WHERE o.journal_position > coalesce(
                     (SELECT last_position FROM outbox_consumers WHERE name = ?1), 0)
                 ORDER BY o.journal_position LIMIT 1",
            )?;
            let mut rows = statement.query([consumer])?;
            rows.next()?
                .map(|row| {
                    Ok::<_, StoreError>((row.get::<_, i64>("journal_position")?, read_event(row)?))
                })
                .transpose()?
        };
        let Some((position, event)) = next else {
            return Ok(None);
        };
        apply(&transaction, &event)?;
        transaction.execute(
            "INSERT INTO outbox_consumers (name, last_position) VALUES (?1, ?2)
             ON CONFLICT (name) DO UPDATE SET last_position = excluded.last_position",
            params![consumer, position],
        )?;
        transaction.commit()?;
        Ok(Some(event.id))
    }
}
