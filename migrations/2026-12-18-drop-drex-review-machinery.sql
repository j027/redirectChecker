-- Remove unused Drex human-review tables, columns, and indexes while
-- preserving full classification telemetry in decision_model_checks.

DROP INDEX IF EXISTS idx_decision_model_checks_image;
DROP INDEX IF EXISTS idx_decision_model_checks_review;

ALTER TABLE decision_model_checks
    DROP COLUMN IF EXISTS image_id,
    DROP COLUMN IF EXISTS review_reason,
    DROP COLUMN IF EXISTS reviewed_at,
    DROP COLUMN IF EXISTS reviewed_label,
    DROP COLUMN IF EXISTS notes;

DROP TABLE IF EXISTS decision_model_images;
