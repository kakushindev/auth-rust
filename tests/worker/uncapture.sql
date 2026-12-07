-- Undo capture.sql (tests/worker/differential.py).
DROP TRIGGER IF EXISTS p5_capture_task ON authentik_tasks_task;
DROP TRIGGER IF EXISTS p5_capture_cache ON django_postgres_cache_cacheentry;
DROP TRIGGER IF EXISTS p5_capture_channel ON django_channels_postgres_message;
DROP FUNCTION IF EXISTS p5_capture_task(), p5_capture_cache(), p5_capture_channel();
DROP TABLE IF EXISTS p5_task_message, p5_cache_write, p5_channel_message;
