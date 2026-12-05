-- Bound dispatch admission to the reservation's journal history.
CREATE INDEX reservation_journal_by_id
ON journal_events(json_extract(payload_json, '$.data.id'))
WHERE json_extract(payload_json, '$.kind') = 'reservation_recorded';
