-- P5 worker differential (differential.py): keep what the workers consume
-- or overwrite. A task's message is emptied when it is acked, so every
-- message is copied when its row is inserted (and the queued ones now); the
-- policy cache and the channel layer are keyed state, so every write is
-- logged. uncapture.sql removes all of it before the schema guard.
CREATE TABLE p5_task_message (message_id uuid PRIMARY KEY, message bytea NOT NULL);
CREATE TABLE p5_cache_write (id bigserial PRIMARY KEY, cache_key text NOT NULL, value text NOT NULL, expires timestamptz NOT NULL, at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE TABLE p5_channel_message (id bigserial PRIMARY KEY, channel text NOT NULL, message bytea NOT NULL, ttl double precision NOT NULL);
INSERT INTO p5_task_message SELECT message_id, message FROM authentik_tasks_task
  WHERE message IS NOT NULL AND octet_length(message) > 0 AND state NOT IN ('done', 'rejected');
CREATE FUNCTION p5_capture_task() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.message IS NOT NULL AND octet_length(NEW.message) > 0 THEN
    INSERT INTO p5_task_message VALUES (NEW.message_id, NEW.message) ON CONFLICT DO NOTHING;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER p5_capture_task AFTER INSERT ON authentik_tasks_task FOR EACH ROW EXECUTE FUNCTION p5_capture_task();
CREATE FUNCTION p5_capture_cache() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO p5_cache_write (cache_key, value, expires) VALUES (NEW.cache_key, NEW.value, NEW.expires);
  RETURN NEW;
END $$;
CREATE TRIGGER p5_capture_cache AFTER INSERT OR UPDATE ON django_postgres_cache_cacheentry FOR EACH ROW EXECUTE FUNCTION p5_capture_cache();
CREATE FUNCTION p5_capture_channel() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO p5_channel_message (channel, message, ttl) VALUES (NEW.channel, NEW.message, extract(epoch FROM NEW.expires - now()));
  RETURN NEW;
END $$;
CREATE TRIGGER p5_capture_channel AFTER INSERT ON django_channels_postgres_message FOR EACH ROW EXECUTE FUNCTION p5_capture_channel();
