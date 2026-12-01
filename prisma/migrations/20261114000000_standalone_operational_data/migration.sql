CREATE TABLE IF NOT EXISTS "AuthOperationalSample" (
 bucket timestamptz PRIMARY KEY,
 observed_at timestamptz NOT NULL,
 instance_id text NOT NULL,
 sessions integer CHECK (sessions >= 0),
 errors_total bigint NOT NULL CHECK (errors_total >= 0),
 errors_delta bigint CHECK (errors_delta >= 0),
 interval_start timestamptz
);
CREATE TABLE IF NOT EXISTS "AuthAlertRule" (
 id uuid PRIMARY KEY,
 version integer NOT NULL DEFAULT 1 CHECK (version > 0),
 name varchar(80) NOT NULL,
 metric text NOT NULL CHECK (metric IN ('failed_signins','failure_rate','grant_failures','high_risk_signins','collection_failures')),
 threshold integer NOT NULL CHECK (threshold > 0 AND threshold <= 100000),
 window_minutes integer NOT NULL CHECK (window_minutes IN (5,15,60)),
 hold_minutes integer NOT NULL CHECK (hold_minutes IN (0,2,5,10)),
 severity text NOT NULL CHECK (severity IN ('warning','critical')),
 enabled boolean NOT NULL,
 email boolean NOT NULL DEFAULT false,
 repeat_minutes integer NOT NULL CHECK (repeat_minutes IN (60,360,1440)),
 min_attempts integer CHECK (min_attempts BETWEEN 5 AND 1000),
 snoozed_until timestamptz,
 state text NOT NULL DEFAULT 'unknown' CHECK (state IN ('unknown','normal','pending','firing','disabled')),
 condition_since timestamptz,
 evaluated_at timestamptz,
 last_value numeric,
 reason text,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 updated_by text NOT NULL,
 CHECK ((metric = 'failure_rate' AND threshold <= 100 AND min_attempts IS NOT NULL) OR (metric <> 'failure_rate' AND min_attempts IS NULL))
);
CREATE TABLE IF NOT EXISTS "AuthAlertIncident" (
 id uuid PRIMARY KEY,
 rule_id uuid NOT NULL REFERENCES "AuthAlertRule"(id),
 rule_version integer NOT NULL,
 name varchar(80) NOT NULL,
 metric text NOT NULL,
 severity text NOT NULL,
 threshold integer NOT NULL,
 window_minutes integer NOT NULL,
 observed_value numeric NOT NULL,
 started_at timestamptz NOT NULL,
 last_observed_at timestamptz NOT NULL,
 resolved_at timestamptz,
 resolution text,
 acknowledged_at timestamptz,
 acknowledged_by text
);
CREATE UNIQUE INDEX IF NOT EXISTS "AuthAlertIncident_one_open" ON "AuthAlertIncident"(rule_id) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS "AuthAlertIncident_recent" ON "AuthAlertIncident"(started_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS "AuthAlertDelivery" (
 id uuid PRIMARY KEY,
 incident_id uuid REFERENCES "AuthAlertIncident"(id) ON DELETE CASCADE,
 kind text NOT NULL CHECK (kind IN ('firing','resolved','reminder','test')),
 sequence integer NOT NULL DEFAULT 0,
 state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','leased','sent','failed','cancelled')),
 attempts integer NOT NULL DEFAULT 0,
 due_at timestamptz NOT NULL DEFAULT now(),
 lease_until timestamptz,
 lease_token uuid,
 sent_at timestamptz,
 error_code text,
 UNIQUE(incident_id,kind,sequence)
);
CREATE INDEX IF NOT EXISTS "AuthAlertDelivery_due" ON "AuthAlertDelivery"(due_at) WHERE state IN ('pending','leased');

CREATE TABLE "AuthSessionPolicy" (
  id integer PRIMARY KEY CHECK (id = 1),
  version integer NOT NULL DEFAULT 1 CHECK (version > 0),
  doc jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  updated_by text NOT NULL
);
INSERT INTO "AuthSessionPolicy"(id,doc,updated_by) VALUES
(1,'{"reuseEnabled":true,"reauthAfterSeconds":604800,"allowPersistentSignIn":true,"applications":{}}','initial-install');
