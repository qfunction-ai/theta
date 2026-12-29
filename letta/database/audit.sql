-- The audit log on Postgres: what stands beside the table audit.security_events. The migration runs this once, and `theta migrate` at
-- every start, so each statement can run again. The rights are in accounts.py.

CREATE TABLE IF NOT EXISTS audit.settings (
  id int PRIMARY KEY CHECK (id = 1),
  keep_days int NOT NULL
);
CREATE TABLE IF NOT EXISTS audit.state (
  id int PRIMARY KEY CHECK (id = 1),
  last_number bigint NOT NULL,
  last_hash text NOT NULL,
  deleted_before timestamptz,  -- no event from after this moment is deleted
  last_run timestamptz,        -- of the deletion
  log text NOT NULL            -- the log's name. It changes when a backup is restored, because numbers can come a second time then
);
CREATE TABLE IF NOT EXISTS audit.writers (role name PRIMARY KEY, writer text NOT NULL);
CREATE TABLE IF NOT EXISTS audit.kinds (kind text PRIMARY KEY, writer text NOT NULL);

-- not with ON CONFLICT: that waits for the process that is numbering events just now
INSERT INTO audit.settings SELECT 1, 365 WHERE NOT EXISTS (SELECT FROM audit.settings);
INSERT INTO audit.state SELECT 1, 0, '', NULL, NULL, gen_random_uuid() WHERE NOT EXISTS (SELECT FROM audit.state);
-- only these writers may write events of these kinds
INSERT INTO audit.kinds VALUES
  ('audit_events_deleted', 'audit'), ('audit_gap', 'audit'), ('audit_restored', 'audit'), ('audit_retention_changed', 'migrate')
ON CONFLICT (kind) DO UPDATE SET writer = excluded.writer;


CREATE OR REPLACE FUNCTION audit.short(value text) RETURNS text LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN length(value) > 2000 THEN left(value, 2000) || '…' ELSE value END
$$;


-- Each new event: who wrote it, when, and how long it stays. Whatever the sender says about these doesn't count.
CREATE OR REPLACE FUNCTION audit.stamp() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  -- the login, and not the account whose rights this function has
  who text := coalesce((SELECT w.writer FROM audit.writers w WHERE w.role = session_user), 'operator');
  only_for text := (SELECT k.writer FROM audit.kinds k WHERE k.kind = new.event_type);
  data text := new.event_data::text;
BEGIN
  IF only_for <> who THEN RAISE EXCEPTION 'the kind % is reserved', new.event_type; END IF;
  new.writer := who;
  new.created_at := clock_timestamp();
  new.keep_until := new.created_at + make_interval(days => greatest(90, (SELECT keep_days FROM audit.settings)));
  new.number := NULL;
  new.previous_hash := NULL;
  new.hash := NULL;
  new.log := NULL;
  -- a name of a gigabyte would stop the hashes of all later events. It's shortened and not refused, so nobody can keep an event out
  IF length(new.id) > 200 THEN RAISE EXCEPTION 'the id is too long'; END IF;
  new.event_type := audit.short(new.event_type);
  new.agent_id := audit.short(new.agent_id);
  new.step_id := audit.short(new.step_id);
  new.run_id := audit.short(new.run_id);
  new.actor_id := audit.short(new.actor_id);
  new.principal_id := audit.short(new.principal_id);
  new.principal_scope := audit.short(new.principal_scope);
  new.idp_issuer := audit.short(new.idp_issuer);
  new.idp_subject := audit.short(new.idp_subject);
  new._created_by_id := audit.short(new._created_by_id);
  new._last_updated_by_id := audit.short(new._last_updated_by_id);
  IF octet_length(data) > 65536 THEN
    new.event_data := json_build_object(
      'shortened', true,
      'bytes', octet_length(data),
      'sha256', encode(sha256(convert_to(data, 'UTF8')), 'hex'),
      'start', left(data, 2000)
    );
  END IF;
  RETURN new;
END $$;


-- Every column but the hash itself, in an array, so that it's clear where one ends. The data stays as it was written: it can hold an escape
-- that jsonb refuses.
CREATE OR REPLACE FUNCTION audit.hash_of(e audit.security_events) RETURNS text LANGUAGE sql STABLE
SET search_path = pg_catalog, audit, pg_temp SET timezone = 'UTC' AS $$
  SELECT encode(sha256(convert_to(
    jsonb_build_array(
      e.previous_hash, e.number, e.log, e.id, e.event_type, e.writer, e.scope, e.organization_id, e.agent_id, e.step_id, e.run_id,
      e.actor_id, e.principal_id, e.principal_scope, e.idp_issuer, e.idp_subject, e._created_by_id, e._last_updated_by_id, e.is_deleted,
      (extract(epoch FROM e.created_at) * 1000000)::bigint,
      (extract(epoch FROM e.updated_at) * 1000000)::bigint,
      (extract(epoch FROM e.keep_until) * 1000000)::bigint
    )::text || coalesce(e.event_data::text, ''), 'UTF8')), 'hex')
$$;


-- Numbers without a gap, and in each event the hash of the one before it. An event that is committed late gets a later number.
CREATE OR REPLACE FUNCTION audit.number_events(most int) RETURNS int LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  s audit.state;
  e audit.security_events;
  done int := 0;
BEGIN
  SELECT * INTO s FROM audit.state FOR UPDATE;  -- one at a time
  FOR e IN SELECT * FROM audit.security_events WHERE number IS NULL ORDER BY created_at, id LIMIT most LOOP
    e.number := s.last_number + 1;
    e.previous_hash := s.last_hash;
    e.log := s.log;
    e.hash := audit.hash_of(e);
    UPDATE audit.security_events SET number = e.number, previous_hash = e.previous_hash, log = e.log, hash = e.hash WHERE id = e.id;
    s.last_number := e.number;
    s.last_hash := e.hash;
    done := done + 1;
  END LOOP;
  UPDATE audit.state SET last_number = s.last_number, last_hash = s.last_hash;
  RETURN done;
END $$;


-- Deletes events whose time is over, always from the beginning, and writes an event about it.
--
-- `deleted_before` protects the log from a wrong clock. It moves ten times as fast as the time between two runs, and by at most ten days
-- in one run. So a clock that is a year ahead deletes next to nothing before somebody notices, and after a long pause it catches up.
CREATE OR REPLACE FUNCTION audit.delete_due(OUT first bigint, OUT last bigint, OUT count bigint) LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp SET timezone = 'UTC' AS $$
DECLARE
  s audit.state;
  this_run timestamptz := clock_timestamp();
  oldest_that_stays timestamptz := this_run - make_interval(days => greatest(90, (SELECT keep_days FROM audit.settings)));
  first_that_stays bigint;
  -- an event from a moment when the clock was ahead: its date says nothing, so it goes when an event after it goes
  a_true_date timestamptz := this_run + interval '1 day';
  last_hash text;
BEGIN
  SELECT * INTO s FROM audit.state FOR UPDATE;
  first := 0;
  last := 0;
  count := 0;
  IF s.last_run IS NULL OR s.deleted_before IS NULL THEN
    s.deleted_before := (SELECT min(created_at) FROM audit.security_events);
  ELSE
    s.deleted_before := least(
      s.deleted_before + 10 * least(greatest(this_run - s.last_run, interval '0'), interval '1 day'),
      greatest(s.deleted_before, oldest_that_stays)
    );
  END IF;
  UPDATE audit.state SET deleted_before = s.deleted_before, last_run = this_run;
  IF s.deleted_before IS NULL THEN RETURN; END IF;

  SELECT coalesce(min(number), s.last_number + 1) INTO first_that_stays FROM audit.security_events
  WHERE number IS NOT NULL AND (created_at <= a_true_date) IS NOT FALSE
    AND (keep_until >= this_run OR created_at >= s.deleted_before OR created_at >= oldest_that_stays) IS NOT FALSE;
  first_that_stays := 1 + coalesce((
    SELECT max(number) FROM audit.security_events WHERE number < first_that_stays AND (created_at <= a_true_date) IS NOT FALSE
  ), 0);
  SELECT coalesce(min(number), 0), coalesce(max(number), 0), count(*) INTO first, last, count
  FROM audit.security_events WHERE number < first_that_stays;
  IF count = 0 THEN RETURN; END IF;

  SELECT hash INTO last_hash FROM audit.security_events WHERE number = last;
  DELETE FROM audit.security_events WHERE number < first_that_stays;
  INSERT INTO audit.security_events (id, event_type, scope, event_data) VALUES (
    'sevt-' || gen_random_uuid(), 'audit_events_deleted', 'deployment',
    json_build_object('first', first, 'last', last, 'count', count, 'hash_of_the_last', last_hash, 'before', s.deleted_before)
  );
END $$;


-- What the process that looks after the log has found.
CREATE OR REPLACE FUNCTION audit.report(kind text, data json) RETURNS void LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, audit, pg_temp AS $$
BEGIN
  IF kind IN ('audit_gap', 'audit_restored') IS NOT TRUE THEN RAISE EXCEPTION 'the kind % is not allowed here', kind; END IF;
  IF kind = 'audit_restored' THEN UPDATE audit.state SET log = gen_random_uuid(); END IF;
  INSERT INTO audit.security_events (id, event_type, scope, event_data) VALUES ('sevt-' || gen_random_uuid(), kind, 'deployment', data);
END $$;
