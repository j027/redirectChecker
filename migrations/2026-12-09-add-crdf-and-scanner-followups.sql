-- Expand report_followups with a terminal 'completed' state, a per-channel
-- due-poll index, CRDF Labs v2 follow-ups, and scanner (URLScan / Cloudflare
-- URL Scanner) follow-ups. Also map MSRC into report_action_times.

ALTER TABLE report_followups
    DROP CONSTRAINT IF EXISTS report_followups_status_check;

ALTER TABLE report_followups
    ADD CONSTRAINT report_followups_status_check
        CHECK (status IN ('active', 'completed', 'expired', 'archived', 'not_found', 'failed'));

CREATE INDEX IF NOT EXISTS idx_report_followups_channel_due
    ON report_followups (channel, next_check_at)
    WHERE status = 'active';

-- CRDF Threat Center v2 submission tracking (also serves legacy v1 refs).
CREATE TABLE IF NOT EXISTS crdf_report_followups
(
    followup_id           BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    submission_ref        TEXT        NOT NULL UNIQUE,
    api_version           TEXT        NOT NULL DEFAULT 'v2',
    report_url            TEXT,
    submission_state      TEXT,
    url_state             TEXT,
    verdict               TEXT,
    added_to_database     BOOLEAN     NOT NULL DEFAULT FALSE,
    urls_accepted         INTEGER,
    urls_rejected         INTEGER,
    urls_error            INTEGER,
    urls_total            INTEGER,
    provider_submitted_at TIMESTAMPTZ,
    first_flagged_at      TIMESTAMPTZ,
    completed_at          TIMESTAMPTZ,
    last_payload          JSONB
);

CREATE INDEX IF NOT EXISTS idx_crdf_followups_verdict
    ON crdf_report_followups (verdict)
    WHERE verdict IS NOT NULL;

-- Async URL scanner follow-up tracking (urlscan, cloudflare_urlscan).
CREATE TABLE IF NOT EXISTS scanner_report_followups
(
    followup_id      BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    scan_id          TEXT        NOT NULL,
    result_url       TEXT,
    api_url          TEXT,
    scan_status      TEXT,
    malicious        BOOLEAN,
    score            INTEGER,
    verdict_label    TEXT,
    categories       TEXT[]      NOT NULL DEFAULT '{}',
    brands           TEXT[]      NOT NULL DEFAULT '{}',
    tags             TEXT[]      NOT NULL DEFAULT '{}',
    http_status      INTEGER,
    scan_finished_at TIMESTAMPTZ,
    last_payload     JSONB
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_scanner_followups_scan_id
    ON scanner_report_followups (scan_id);

-- Update report_action_times view to include MSRC Azure host suspensions.
CREATE OR REPLACE VIEW report_action_times AS
WITH first_report AS (
    SELECT
        redirect_destination_id,
        channel,
        MIN(submitted_at) AS first_requested_at,
        MIN(started_at) AS first_started_at,
        MIN(completed_at) FILTER (
            WHERE status IN ('success', 'submitted')
        ) AS first_success_at
    FROM report_submissions
    WHERE redirect_destination_id IS NOT NULL
    GROUP BY redirect_destination_id, channel
)
SELECT
    fr.redirect_destination_id,
    rd.destination_url,
    fr.channel,
    CASE
        WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'web_risk')
            THEN 'safe_browsing'
        ELSE fr.channel
    END AS channel_group,
    fr.first_requested_at,
    fr.first_started_at,
    fr.first_success_at,
    CASE fr.channel
        WHEN 'safe_browsing_crx' THEN ts.safebrowsing_flagged_at
        WHEN 'safe_browsing_web_form' THEN ts.safebrowsing_flagged_at
        WHEN 'web_risk' THEN ts.safebrowsing_flagged_at
        WHEN 'netcraft' THEN ts.netcraft_flagged_at
        WHEN 'smartscreen' THEN ts.smartscreen_flagged_at
        WHEN 'xarf' THEN
            CASE WHEN ts.host_status_provider = 'forge' THEN ts.host_status_at END
        WHEN 'msrc' THEN
            CASE WHEN ts.host_status_provider IN ('azurefd', 'azurestaticapps') THEN ts.host_status_at END
    END AS action_at,
    CASE
        WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'web_risk')
            THEN 'safebrowsing_flag'
        WHEN fr.channel = 'netcraft' THEN 'netcraft_flag'
        WHEN fr.channel = 'smartscreen' THEN 'smartscreen_flag'
        WHEN fr.channel IN ('xarf', 'msrc') THEN 'host_suspension'
    END AS action_kind,
    ts.host_status_provider
FROM first_report fr
JOIN redirect_destinations rd ON rd.id = fr.redirect_destination_id
JOIN takedown_status ts ON ts.redirect_destination_id = fr.redirect_destination_id;
