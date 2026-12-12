-- idx_check_results_monitor_id (monitor_id) is redundant: every query that
-- filters check_results by monitor_id, and the ON DELETE CASCADE lookup when
-- a monitor is deleted, can use idx_check_results_checked_at
-- (monitor_id, checked_at), whose first column is monitor_id. Dropping it
-- saves one index update per inserted and per pruned row and its disk space
-- (the freed pages are reused; the file does not shrink until VACUUM).
DROP INDEX IF EXISTS idx_check_results_monitor_id;
