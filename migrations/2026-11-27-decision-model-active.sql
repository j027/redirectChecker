-- Decision model v2: affiliate-scary verdicts and advisory/active actions.

ALTER TABLE decision_model_checks
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_probability FLOAT,
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_is_scareware BOOLEAN,
  ADD COLUMN IF NOT EXISTS decision_model_action TEXT,
  ADD COLUMN IF NOT EXISTS decision_model_applied BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS decision_model_mode TEXT;

ALTER TABLE ads
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_probability FLOAT,
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_is_scareware BOOLEAN,
  ADD COLUMN IF NOT EXISTS decision_model_action TEXT,
  ADD COLUMN IF NOT EXISTS decision_model_applied BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS decision_model_mode TEXT;

ALTER TABLE redirect_destinations
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_probability FLOAT,
  ADD COLUMN IF NOT EXISTS decision_model_affiliate_is_scareware BOOLEAN,
  ADD COLUMN IF NOT EXISTS decision_model_action TEXT,
  ADD COLUMN IF NOT EXISTS decision_model_applied BOOLEAN DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS decision_model_mode TEXT;

CREATE INDEX IF NOT EXISTS idx_decision_model_checks_action
  ON decision_model_checks (decision_model_action, created_at DESC);
