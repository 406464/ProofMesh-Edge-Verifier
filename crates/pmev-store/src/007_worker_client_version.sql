-- Persist each worker's self-reported `client_version` from `/edge/v2/heartbeat`
-- so `/v1/stats` and the Host dashboard reflect real per-worker upgrades
-- (e.g. `pmev-0.1.0` -> `pmev-0.2.0`) instead of a hardcoded fallback.
ALTER TABLE workers ADD COLUMN client_version TEXT;
