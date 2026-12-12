-- Daily uptime rollup: one row per monitor and UTC day ('YYYY-MM-DD', the
-- first 10 characters of check_results.checked_at) with the number of checks
-- and of 'up' checks, so uptime timelines read at most one row per day
-- instead of aggregating every raw check result of the window.
--
-- The trigger adds every inserted check result to its day in the same
-- statement (every insert path: scheduler, heartbeat pings, overdue
-- heartbeats). Deleting results is not mirrored by a trigger on purpose:
-- ResetMonitorHistory deletes the monitor's rollup rows itself, deleting a
-- monitor cascades, and the retention pruner leaves the rollup alone (it
-- keeps the counts of pruned days, see PruneDailyUptime).
--
-- Keep these statements identical to 001_init.sql (a fresh install runs only
-- the baseline).
CREATE TABLE IF NOT EXISTS daily_uptime (
    monitor_id INTEGER NOT NULL,
    day TEXT NOT NULL,
    total_checks INTEGER NOT NULL DEFAULT 0,
    up_checks INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (monitor_id, day),
    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
) WITHOUT ROWID;

-- Backfill from the existing check results, in the migration's transaction:
-- interrupted, it rolls back and runs again at the next start. One scan of
-- the table in rowid order plus a sort (NOT INDEXED: through the
-- (monitor_id, checked_at) index every row costs a random table lookup,
-- about 2.5 times slower). Re-running it sets the days that still have raw
-- results to their counts again and leaves the others (idempotent). Results
-- of monitors that no longer exist (possible only in databases written with
-- foreign keys off) are skipped.
INSERT INTO daily_uptime (monitor_id, day, total_checks, up_checks)
SELECT monitor_id, substr(checked_at, 1, 10), COUNT(*), SUM(status = 'up')
FROM check_results NOT INDEXED
WHERE monitor_id IN (SELECT id FROM monitors)
GROUP BY monitor_id, substr(checked_at, 1, 10)
ON CONFLICT (monitor_id, day) DO UPDATE SET
    total_checks = excluded.total_checks,
    up_checks = excluded.up_checks;

CREATE TRIGGER IF NOT EXISTS check_results_daily_uptime
AFTER INSERT ON check_results
BEGIN
    INSERT INTO daily_uptime (monitor_id, day, total_checks, up_checks)
    VALUES (NEW.monitor_id, substr(NEW.checked_at, 1, 10), 1, NEW.status = 'up')
    ON CONFLICT (monitor_id, day) DO UPDATE SET
        total_checks = total_checks + 1,
        up_checks = up_checks + excluded.up_checks;
END;
