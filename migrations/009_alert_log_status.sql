-- Record the outcome of each alert delivery: before this migration a row was
-- written for every delivery attempt, also when the email or webhook failed,
-- and read as "sent".
--
-- status: 'sent' (accepted by the SMTP server, webhook or Slack), 'failed'
-- (attempted, failed), 'refused' (not attempted: unverified contact, address
-- or destination not allowed), 'deferred' (an alert email over the
-- per-contact hourly cap, waiting for the next summary email), 'summarized'
-- (a deferred alert delivered in a summary email accepted by the SMTP
-- server). Rows from before this migration cannot be classified and get
-- 'unknown', as do rows a previous binary writes after a downgrade. detail:
-- why, for outcomes other than 'sent'. channel: 'email', 'slack' or
-- 'webhook' ('' before this migration): a contact keeps its id when its type
-- changes, and only emails count towards the email cap.
--
-- idx_alert_log_contact_sent serves the per-contact count of alert emails
-- sent in the last hour (MAX_ALERT_EMAILS_PER_HOUR); the partial index
-- idx_alert_log_deferred finds pending (deferred) alerts without scanning.
--
-- Keep these statements in step with 001_init.sql (a fresh install runs only
-- the baseline).
ALTER TABLE alert_log ADD COLUMN status TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE alert_log ADD COLUMN detail TEXT NOT NULL DEFAULT '';
ALTER TABLE alert_log ADD COLUMN channel TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_alert_log_contact_sent ON alert_log(alert_contact_id, sent_at);
CREATE INDEX IF NOT EXISTS idx_alert_log_deferred ON alert_log(alert_contact_id, monitor_id) WHERE status = 'deferred';
