-- Table for storing the source redirect information
CREATE TABLE IF NOT EXISTS redirects
(
    id             SERIAL PRIMARY KEY,
    source_url     TEXT NOT NULL, -- The URL that triggers a redirect
    type           TEXT NOT NULL, -- The type of redirect, stored as a string.
    created_at     TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    deleted_at     TIMESTAMPTZ DEFAULT NULL, -- When the redirect was retired (soft delete)
    deleted_reason TEXT        DEFAULT NULL  -- 'dns_unresolvable', 'inactive_scam', 'manual'
);

-- Tracks bounded add-to-redirect-checker attempts per cloaker hostname. Lets
-- transient failures retry on later sightings, while dead redirects stop being
-- retried forever once status is 'exhausted'.
CREATE TABLE IF NOT EXISTS redirect_add_attempts
(
    hostname        TEXT PRIMARY KEY, -- Cloaker candidate hostname
    attempts        INTEGER     NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ DEFAULT NULL,
    status          TEXT        NOT NULL DEFAULT 'pending', -- 'pending', 'added', 'exhausted'
    last_error      TEXT,
    created_at      TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- Table for storing where the redirect actually goes,
-- along with timestamps to record when the destination was first and last seen.
CREATE TABLE IF NOT EXISTS redirect_destinations
(
    id                 SERIAL PRIMARY KEY,
    redirect_id        INTEGER     NOT NULL REFERENCES redirects (id) ON DELETE CASCADE,
    destination_url    TEXT UNIQUE NOT NULL,                  -- The target URL where the redirect sends the user
    first_seen         TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, -- When this destination was first recorded
    last_seen          TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, -- When this destination was most recently observed
    is_scam            BOOLEAN     DEFAULT FALSE,             -- Whether the destination is classified as a scam
    hostname           TEXT UNIQUE NOT NULL,                  -- hostname for deduplication purposes
    classifier_is_scam BOOLEAN     DEFAULT NULL,              -- Raw classifier output
    confidence_score   FLOAT       DEFAULT NULL,              -- Classifier confidence in its prediction
    -- Signal detection columns
    signal_fullscreen          BOOLEAN DEFAULT FALSE,         -- Fullscreen API was requested
    signal_keyboard_lock       BOOLEAN DEFAULT FALSE,         -- Keyboard lock API was requested
    signal_pointer_lock        BOOLEAN DEFAULT FALSE,         -- Pointer lock API was requested
    signal_third_party_hosting BOOLEAN DEFAULT FALSE,         -- Hosted on third-party platform
    signal_ip_address          BOOLEAN DEFAULT FALSE,         -- Hosted on IP address instead of domain
    signal_page_frozen         BOOLEAN DEFAULT FALSE,         -- Page load was frozen/slow (advisory)
    signal_worker_bomb         BOOLEAN DEFAULT FALSE,         -- Many web workers spawned (scam tactic)
    -- Advisory decision-model result (latest)
    decision_model_target_probability FLOAT,
    decision_model_affiliate_probability FLOAT,
    decision_model_is_target          BOOLEAN,
    decision_model_affiliate_is_scareware BOOLEAN,
    decision_model_threshold          FLOAT,
    decision_model_model              TEXT,
    decision_model_prompt_version     TEXT,
    decision_model_checked_at         TIMESTAMPTZ,
    decision_model_latency_ms         INTEGER,
    decision_model_cost               NUMERIC(12, 8),
    decision_model_error              TEXT,
    decision_model_action             TEXT,
    decision_model_applied            BOOLEAN DEFAULT FALSE,
    decision_model_mode               TEXT,
    discovery_source                  TEXT NOT NULL DEFAULT 'redirect',
    discovered_from_destination_id    INTEGER REFERENCES redirect_destinations (id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_redirect_destinations_discovery_source
    ON redirect_destinations (redirect_id, discovery_source, last_seen DESC);

-- Table for tracking takendown status of redirect destinations over time
CREATE TABLE IF NOT EXISTS takedown_status
(
    id                      SERIAL PRIMARY KEY,
    redirect_destination_id INTEGER NOT NULL REFERENCES redirect_destinations (id) ON DELETE CASCADE,

    -- Security service flags (NULL = not flagged, timestamp = when flagged)
    safebrowsing_flagged_at TIMESTAMPTZ DEFAULT NULL, -- When this URL was flagged by Google SafeBrowsing
    netcraft_flagged_at     TIMESTAMPTZ DEFAULT NULL, -- When this URL was flagged by Netcraft
    smartscreen_flagged_at  TIMESTAMPTZ DEFAULT NULL, -- When this URL was flagged by Microsoft SmartScreen

    -- DNS resolution status (NULL = still resolving, timestamp = when first found unresolvable)
    dns_unresolvable_at     TIMESTAMPTZ DEFAULT NULL, -- When the DNS record stopped resolving

    -- Provider-level suspension/unavailability (Forge, Bunny, ...)
    host_status_at          TIMESTAMPTZ DEFAULT NULL, -- When the host status was detected
    host_status_kind        TEXT DEFAULT NULL,         -- 'suspended_confirmed' | 'unavailable'
    host_status_provider    TEXT DEFAULT NULL,         -- 'forge' | 'bunny' | ...
    host_status_reason      TEXT DEFAULT NULL,         -- 'legal_451' | 'suspended_or_not_configured' | ...
    host_status_url         TEXT DEFAULT NULL,         -- Final URL (e.g. suspended.on-forge.com)

    -- Tracking fields
    last_checked            TIMESTAMPTZ DEFAULT NULL, -- When security checks were last performed
    check_active            BOOLEAN     DEFAULT TRUE, -- Whether this URL should be checked in future runs

    UNIQUE (redirect_destination_id)
);

-- Index for efficient lookup of active checks
CREATE INDEX IF NOT EXISTS idx_takedown_status_active ON takedown_status (check_active);

-- Table for storing and caching user agents
CREATE TABLE IF NOT EXISTS user_agents
(
    id           SERIAL PRIMARY KEY,
    user_agent   TEXT NOT NULL,
    last_updated TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS url_training_dataset
(
    uuid             UUID PRIMARY KEY,
    url              TEXT UNIQUE NOT NULL,
    is_scam          BOOLEAN,
    confidence_score FLOAT,
    html_sha256      TEXT,
    html_tlsh        TEXT,
    image_sha256     TEXT,
    image_dhash      TEXT,
    dedupe_version   INTEGER     DEFAULT 1,
    created_at       TIMESTAMP   DEFAULT CURRENT_TIMESTAMP,
    last_updated     TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_url_training_dataset_is_scam ON url_training_dataset (is_scam);
CREATE INDEX IF NOT EXISTS idx_url_training_dataset_html_sha256 ON url_training_dataset (html_sha256);
CREATE INDEX IF NOT EXISTS idx_url_training_dataset_image_sha256 ON url_training_dataset (image_sha256);

-- Main ads table - generic for all ad types
CREATE TABLE IF NOT EXISTS ads
(
    id                 UUID PRIMARY KEY,
    ad_type            VARCHAR(50) NOT NULL,
    initial_url        TEXT        NOT NULL, -- Original ad URL
    final_url          TEXT        NOT NULL, -- Where it ultimately leads
    redirect_path      TEXT[]      NOT NULL, -- PostgreSQL array of URLs in redirect chain
    classifier_is_scam BOOLEAN,              -- Raw classifier output
    confidence_score   FLOAT,                -- Classifier confidence in its prediction
    is_scam            BOOLEAN     NOT NULL, -- Effective decision (classifier_is_scam AND confidence >= threshold AND has signal)
    first_seen         TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    last_seen          TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    last_updated       TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    -- Signal detection columns
    signal_fullscreen          BOOLEAN DEFAULT FALSE,         -- Fullscreen API was requested
    signal_keyboard_lock       BOOLEAN DEFAULT FALSE,         -- Keyboard lock API was requested
    signal_pointer_lock        BOOLEAN DEFAULT FALSE,         -- Pointer lock API was requested
    signal_third_party_hosting BOOLEAN DEFAULT FALSE,         -- Hosted on third-party platform
    signal_ip_address          BOOLEAN DEFAULT FALSE,         -- Hosted on IP address instead of domain
    signal_page_frozen         BOOLEAN DEFAULT FALSE,         -- Page load was frozen/slow (advisory)
    signal_worker_bomb         BOOLEAN DEFAULT FALSE,         -- Many web workers spawned (scam tactic)
    -- Advisory decision-model result (latest)
    decision_model_target_probability FLOAT,
    decision_model_affiliate_probability FLOAT,
    decision_model_is_target          BOOLEAN,
    decision_model_affiliate_is_scareware BOOLEAN,
    decision_model_threshold          FLOAT,
    decision_model_model              TEXT,
    decision_model_prompt_version     TEXT,
    decision_model_checked_at         TIMESTAMPTZ,
    decision_model_latency_ms         INTEGER,
    decision_model_cost               NUMERIC(12, 8),
    decision_model_error              TEXT,
    decision_model_action             TEXT,
    decision_model_applied            BOOLEAN DEFAULT FALSE,
    decision_model_mode               TEXT
);

-- Search ad specific attributes
CREATE TABLE IF NOT EXISTS search_ads
(
    ad_id      UUID PRIMARY KEY REFERENCES ads (id) ON DELETE CASCADE,
    ad_url     TEXT NOT NULL, -- The actual clickable URL in the ad
    ad_text    TEXT,          -- The displayed ad text
    search_url TEXT           -- Optional: the URL used to find this ad
);

-- Taboola-specific campaign/creative metadata
CREATE TABLE IF NOT EXISTS taboola_ads
(
    ad_id              UUID PRIMARY KEY REFERENCES ads (id) ON DELETE CASCADE,
    bid_id             TEXT,
    impression_id      TEXT,
    campaign_id        TEXT,
    creative_id        TEXT,
    advertiser_domain  TEXT,
    title              TEXT,
    description        TEXT,
    branding_text      TEXT,
    cta_text           TEXT,
    thumbnail_url      TEXT,
    click_url          TEXT,
    placement          TEXT,
    bidfloor           FLOAT,
    destination_source TEXT, -- 'maxdest', 'redir', 'adurl', 'ds_dest_url', 'unwrapped_click', 'click', 'raw'
    first_seen         TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    last_seen          TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_taboola_ads_creative
    ON taboola_ads (lower(advertiser_domain), creative_id);
CREATE INDEX IF NOT EXISTS idx_taboola_ads_campaign
    ON taboola_ads (campaign_id);
CREATE INDEX IF NOT EXISTS idx_taboola_ads_last_seen
    ON taboola_ads (last_seen DESC);

-- History table to track status changes
CREATE TABLE IF NOT EXISTS ad_status_history
(
    id                   SERIAL PRIMARY KEY,
    ad_id                UUID REFERENCES ads (id) ON DELETE CASCADE,
    previous_status      BOOLEAN,
    new_status           BOOLEAN,
    classifier_is_scam   BOOLEAN,  -- Raw classifier output at time of change
    confidence_score     FLOAT,    -- Classifier confidence at time of change
    change_date          TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
    reason               TEXT      -- Reason for status change
);

CREATE TABLE IF NOT EXISTS webrisk_monthly_reports
(
    month        DATE PRIMARY KEY,
    report_count INT NOT NULL DEFAULT 0
        CHECK (report_count >= 0)
);

-- Hunter event logs - tracks what each hunter does during its lifecycle
CREATE TABLE IF NOT EXISTS hunter_events (
    id          SERIAL PRIMARY KEY,
    hunter_type VARCHAR(50)  NOT NULL,  -- 'search', 'typosquat', 'pornhub', 'adspyglass', 'scheduler'
    event_type  VARCHAR(50)  NOT NULL,  -- 'cycle_start', 'cycle_end', 'ads_found', 'ad_processed', 'scam_detected', 'error', 'skipped', 'timeout', etc.
    message     TEXT         NOT NULL,  -- Human-readable log message
    details     JSONB        DEFAULT NULL, -- Structured data (URLs, counts, errors, classification results, etc.)
    created_at  TIMESTAMPTZ  DEFAULT CURRENT_TIMESTAMP
);

-- Redirect checker event logs - tracks redirect monitoring activity
CREATE TABLE IF NOT EXISTS redirect_events (
    id          SERIAL PRIMARY KEY,
    event_type  VARCHAR(50)  NOT NULL,  -- 'check_start', 'check_end', 'new_destination', 'classification', 'scam_found', 'no_redirect', 'error'
    source_url  TEXT         DEFAULT NULL, -- The redirect source URL being checked
    message     TEXT         NOT NULL,  -- Human-readable log message
    details     JSONB        DEFAULT NULL, -- Structured data
    created_at  TIMESTAMPTZ  DEFAULT CURRENT_TIMESTAMP
);

-- Persistent append-only log of every scam detection (never pruned)
CREATE TABLE IF NOT EXISTS scam_reports (
    id          SERIAL PRIMARY KEY,
    url         TEXT NOT NULL,
    source_type VARCHAR(50) NOT NULL,  -- 'redirect', 'search', 'pornhub', 'typosquat', 'adspyglass'
    detected_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

-- Indexes
CREATE INDEX IF NOT EXISTS idx_scam_reports_detected ON scam_reports (detected_at);
CREATE INDEX IF NOT EXISTS idx_ads_type ON ads (ad_type);
CREATE INDEX IF NOT EXISTS idx_ads_scam ON ads (is_scam);
CREATE INDEX IF NOT EXISTS idx_ads_last_seen ON ads (last_seen);
CREATE INDEX IF NOT EXISTS idx_search_ads_search_url ON search_ads (search_url);
CREATE INDEX IF NOT EXISTS idx_redirects_active ON redirects (id) WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_redirect_add_attempts_due ON redirect_add_attempts (status, last_attempt_at);
CREATE INDEX IF NOT EXISTS idx_redirect_destinations_hostname ON redirect_destinations (hostname);
CREATE INDEX IF NOT EXISTS idx_hunter_events_type ON hunter_events (hunter_type);
CREATE INDEX IF NOT EXISTS idx_hunter_events_event ON hunter_events (event_type);
CREATE INDEX IF NOT EXISTS idx_hunter_events_created ON hunter_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_redirect_events_type ON redirect_events (event_type);
CREATE INDEX IF NOT EXISTS idx_redirect_events_created ON redirect_events (created_at DESC);

-- Safe Browsing v5: tracks metadata/version state for each hash list
CREATE TABLE IF NOT EXISTS safebrowsing_hash_lists (
    name         TEXT PRIMARY KEY,
    version      BYTEA DEFAULT NULL,
    last_updated TIMESTAMPTZ DEFAULT NULL,
    next_update_at TIMESTAMPTZ DEFAULT NOW()
);

-- Safe Browsing v5: stores hash prefixes from downloaded threat/global-cache lists
CREATE TABLE IF NOT EXISTS safebrowsing_hash_prefixes (
    list_name    TEXT NOT NULL REFERENCES safebrowsing_hash_lists(name) ON DELETE CASCADE,
    hash_prefix  BYTEA NOT NULL,
    PRIMARY KEY (list_name, hash_prefix)
);

CREATE INDEX IF NOT EXISTS idx_safebrowsing_hash_prefixes_prefix ON safebrowsing_hash_prefixes (hash_prefix);

-- Safe Browsing v5: local cache for hashes.search API responses
CREATE TABLE IF NOT EXISTS safebrowsing_hash_cache (
    hash_prefix  BYTEA NOT NULL,
    full_hash    BYTEA NOT NULL,
    threat_types TEXT[] NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (hash_prefix, full_hash)
);

CREATE INDEX IF NOT EXISTS idx_safebrowsing_hash_cache_prefix ON safebrowsing_hash_cache (hash_prefix);
CREATE INDEX IF NOT EXISTS idx_safebrowsing_hash_cache_expires ON safebrowsing_hash_cache (expires_at);

-- Abuse reports audit log - tracks MSRC and XARF reports sent to hosting providers (never pruned)
CREATE TABLE IF NOT EXISTS abuse_reports (
    id              SERIAL PRIMARY KEY,
    provider        TEXT NOT NULL,              -- 'msrc', 'laravel-forge', etc.
    report_type     TEXT NOT NULL,              -- 'msrc_api', 'xarf_email'
    scam_url        TEXT NOT NULL,              -- the reported scam URL
    source_url      TEXT,                       -- the ad/redirect source URL (if available)
    report_payload  JSONB,                      -- full report body sent (MSRC JSON or XARF JSON)
    response_status TEXT,                       -- HTTP status or email send status
    response_body   TEXT,                       -- API response or SMTP response
    reported_at     TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_abuse_reports_provider ON abuse_reports(provider);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_reported_at ON abuse_reports(reported_at);
CREATE INDEX IF NOT EXISTS idx_abuse_reports_dedup ON abuse_reports(provider, scam_url);

-- Lightweight outbound report ledger. One row per report channel attempt.
-- abuse_reports remains the full payload store for MSRC/XARF; this table links
-- to it through abuse_report_id. redirect_destination_id and ad_id are soft
-- references because reportSite() currently runs inside the destination/ad
-- transaction, so hard FKs would block on uncommitted rows.
CREATE TABLE IF NOT EXISTS report_submissions (
    id                       BIGSERIAL PRIMARY KEY,
    channel                  TEXT NOT NULL,
    category                 TEXT NOT NULL,
    status                   TEXT NOT NULL DEFAULT 'queued',
    url                      TEXT NOT NULL,
    source_url               TEXT,
    provider                 TEXT,
    redirect_destination_id  BIGINT,
    ad_id                    UUID,
    submitted_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at               TIMESTAMPTZ,
    completed_at             TIMESTAMPTZ,
    http_status              INTEGER,
    external_id              TEXT,
    external_url             TEXT,
    response_snippet         TEXT,
    error_message            TEXT,
    abuse_report_id          INTEGER REFERENCES abuse_reports(id) ON DELETE SET NULL,
    metadata                 JSONB NOT NULL DEFAULT '{}'::jsonb,

    CONSTRAINT report_submissions_category_check
        CHECK (category IN ('scan', 'threat_intel', 'abuse_report', 'notification')),
    CONSTRAINT report_submissions_status_check
        CHECK (status IN (
            'queued', 'success', 'submitted', 'error',
            'captcha', 'blocked', 'rejected', 'skipped', 'abandoned'
        ))
);

CREATE INDEX IF NOT EXISTS idx_report_submissions_channel_time
    ON report_submissions (channel, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_submissions_url_time
    ON report_submissions (url, submitted_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_submissions_destination
    ON report_submissions (redirect_destination_id, channel, submitted_at DESC)
    WHERE redirect_destination_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_report_submissions_followup
    ON report_submissions (channel, external_id)
    WHERE external_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_report_submissions_pending
    ON report_submissions (channel, submitted_at)
    WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_report_submissions_submitted_at
    ON report_submissions (submitted_at DESC);

-- First successful report per destination/channel, mapped to the flag or
-- provider suspension it is expected to influence. Time-to-action should be
-- measured from first_success_at; first_requested_at includes queue/retry time.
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
        WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'safe_browsing_chrome', 'web_risk')
            THEN 'safe_browsing'
        ELSE fr.channel
    END AS channel_group,
    fr.first_requested_at,
    fr.first_started_at,
    fr.first_success_at,
    CASE fr.channel
        WHEN 'safe_browsing_crx' THEN ts.safebrowsing_flagged_at
        WHEN 'safe_browsing_web_form' THEN ts.safebrowsing_flagged_at
        WHEN 'safe_browsing_chrome' THEN ts.safebrowsing_flagged_at
        WHEN 'web_risk' THEN ts.safebrowsing_flagged_at
        WHEN 'netcraft' THEN ts.netcraft_flagged_at
        WHEN 'smartscreen' THEN ts.smartscreen_flagged_at
        WHEN 'xarf' THEN
            CASE WHEN ts.host_status_provider = 'forge' THEN ts.host_status_at END
        WHEN 'msrc' THEN
            CASE WHEN ts.host_status_provider IN ('azurefd', 'azurestaticapps') THEN ts.host_status_at END
    END AS action_at,
    CASE
        WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'safe_browsing_chrome', 'web_risk')
            THEN 'safebrowsing_flag'
        WHEN fr.channel = 'netcraft' THEN 'netcraft_flag'
        WHEN fr.channel = 'smartscreen' THEN 'smartscreen_flag'
        WHEN fr.channel IN ('xarf', 'msrc') THEN 'host_suspension'
    END AS action_kind,
    ts.host_status_provider
FROM first_report fr
JOIN redirect_destinations rd ON rd.id = fr.redirect_destination_id
JOIN takedown_status ts ON ts.redirect_destination_id = fr.redirect_destination_id;

-- Per-report follow-up tracking. report_submissions remains the append-only
-- ledger of what we sent; these tables track what the provider did afterwards.
CREATE TABLE IF NOT EXISTS report_followups
(
    id                   BIGSERIAL PRIMARY KEY,
    report_submission_id BIGINT      NOT NULL UNIQUE
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    channel              TEXT        NOT NULL,
    origin               TEXT        NOT NULL DEFAULT 'other',
    url                  TEXT        NOT NULL,
    status               TEXT        NOT NULL DEFAULT 'active',
    reported_at          TIMESTAMPTZ NOT NULL,
    expires_at           TIMESTAMPTZ NOT NULL,
    next_check_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    check_count          INTEGER     NOT NULL DEFAULT 0,
    first_checked_at     TIMESTAMPTZ,
    last_checked_at      TIMESTAMPTZ,
    last_success_at      TIMESTAMPTZ,
    consecutive_errors   INTEGER     NOT NULL DEFAULT 0,
    last_error           TEXT,
    last_state           TEXT,
    last_state_at        TIMESTAMPTZ,
    first_flagged_at     TIMESTAMPTZ,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT report_followups_status_check
        CHECK (status IN ('active', 'completed', 'expired', 'archived', 'not_found', 'failed')),
    CONSTRAINT report_followups_origin_check
        CHECK (origin IN ('redirect_checker', 'hunter', 'other'))
);

CREATE INDEX IF NOT EXISTS idx_report_followups_due
    ON report_followups (next_check_at)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_report_followups_channel_due
    ON report_followups (channel, next_check_at)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS idx_report_followups_channel_time
    ON report_followups (channel, reported_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_followups_origin_time
    ON report_followups (origin, reported_at DESC);

CREATE TABLE IF NOT EXISTS netcraft_report_followups
(
    followup_id             BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    submission_uuid         TEXT NOT NULL UNIQUE,
    submitter_email         TEXT,
    provider_submitted_at   TIMESTAMPTZ,
    submission_state        TEXT,
    submission_state_at     TIMESTAMPTZ,
    url_state               TEXT,
    url_state_at            TIMESTAMPTZ,
    first_suspicious_at     TIMESTAMPTZ,
    first_malicious_at      TIMESTAMPTZ,
    flag_time_source        TEXT,
    already_flagged_at      TIMESTAMPTZ,
    credited                BOOLEAN NOT NULL DEFAULT FALSE,
    credited_at             TIMESTAMPTZ,
    credit_source           TEXT,
    provider_tags           JSONB NOT NULL DEFAULT '[]'::jsonb,
    tag_names               TEXT[] NOT NULL DEFAULT '{}',
    url_classification_reason TEXT,
    takedown_state          TEXT,
    takedown_state_at       TIMESTAMPTZ,
    takedown_url_id         TEXT,
    takedown_link           TEXT,
    incident_report_url     TEXT,
    first_takedown_seen_at  TIMESTAMPTZ,
    takedown_resolved_at    TIMESTAMPTZ,
    takedown_time_source    TEXT,
    last_submission_payload JSONB,
    last_url_payload        JSONB
);

CREATE INDEX IF NOT EXISTS idx_netcraft_followups_tag_names
    ON netcraft_report_followups USING GIN (tag_names);

CREATE TABLE IF NOT EXISTS webrisk_report_followups
(
    followup_id              BIGINT PRIMARY KEY
        REFERENCES report_followups (id) ON DELETE CASCADE,
    operation_name           TEXT NOT NULL UNIQUE,
    operation_state          TEXT,
    operation_done           BOOLEAN NOT NULL DEFAULT FALSE,
    operation_create_time    TIMESTAMPTZ,
    operation_update_time    TIMESTAMPTZ,
    operation_completed_at   TIMESTAMPTZ,
    operation_result         JSONB,
    operation_metadata       JSONB,
    operation_threat_types   TEXT[] NOT NULL DEFAULT '{}',
    listed_at                TIMESTAMPTZ,
    closed_at                TIMESTAMPTZ,
    closed_reason            TEXT,
    safe_browsing_flagged_at TIMESTAMPTZ,
    safe_browsing_checked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_state
    ON webrisk_report_followups (operation_state);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_threat_types
    ON webrisk_report_followups USING GIN (operation_threat_types);

CREATE INDEX IF NOT EXISTS idx_webrisk_followups_safe_browsing
    ON webrisk_report_followups (safe_browsing_flagged_at)
    WHERE safe_browsing_flagged_at IS NOT NULL;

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

CREATE TABLE IF NOT EXISTS report_followup_events
(
    id          BIGSERIAL PRIMARY KEY,
    followup_id BIGINT NOT NULL
        REFERENCES report_followups (id) ON DELETE CASCADE,
    channel     TEXT NOT NULL,
    event_type  TEXT NOT NULL,
    from_value  TEXT,
    to_value    TEXT,
    occurred_at TIMESTAMPTZ,
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    dedupe_key  TEXT NOT NULL,
    details     JSONB NOT NULL DEFAULT '{}'::jsonb,

    UNIQUE (followup_id, dedupe_key)
);

CREATE INDEX IF NOT EXISTS idx_report_followup_events_followup
    ON report_followup_events (followup_id, observed_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_followup_events_channel_type
    ON report_followup_events (channel, event_type, observed_at DESC);

CREATE TABLE IF NOT EXISTS report_evidence
(
    id                   BIGSERIAL PRIMARY KEY,
    report_submission_id BIGINT NOT NULL
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    kind                 TEXT NOT NULL,
    sha256               TEXT NOT NULL,
    path                 TEXT NOT NULL,
    mime_type            TEXT,
    bytes                BIGINT,
    captured_at          TIMESTAMPTZ NOT NULL,
    metadata             JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (report_submission_id, kind)
);

CREATE INDEX IF NOT EXISTS idx_report_evidence_sha
    ON report_evidence (sha256);

CREATE TABLE IF NOT EXISTS report_issue_candidates
(
    id                   BIGSERIAL PRIMARY KEY,
    channel              TEXT NOT NULL,
    followup_id          BIGINT NOT NULL
        REFERENCES report_followups (id) ON DELETE CASCADE,
    report_submission_id BIGINT NOT NULL
        REFERENCES report_submissions (id) ON DELETE RESTRICT,
    submission_uuid      TEXT NOT NULL,
    url                  TEXT NOT NULL,
    status               TEXT NOT NULL DEFAULT 'candidate',
    reason               TEXT,
    reviewer_type        TEXT,
    reviewer_notes       TEXT,
    evidence             JSONB NOT NULL DEFAULT '{}'::jsonb,
    payload              JSONB,
    response             JSONB,
    submitted_at               TIMESTAMPTZ,
    resolved_at                TIMESTAMPTZ,
    netcraft_issue_checked_at  TIMESTAMPTZ,
    netcraft_issue_resolved_at TIMESTAMPTZ,
    netcraft_issue_url_state   TEXT,
    netcraft_issue             JSONB,
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT report_issue_candidates_status_check
        CHECK (status IN (
            'candidate',
            'in_review',
            'submitted',
            'rejected',
            'failed',
            'resolved',
            'no_effect',
            'netcraft_declined'
        )),
    CONSTRAINT report_issue_candidates_reviewer_type_check
        CHECK (reviewer_type IS NULL OR reviewer_type IN ('agent', 'human')),
    UNIQUE (channel, submission_uuid, url)
);

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_status
    ON report_issue_candidates (status, created_at);

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_followup
    ON report_issue_candidates (followup_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_issue_candidates_open_sync
    ON report_issue_candidates (netcraft_issue_checked_at ASC NULLS FIRST, id ASC)
    WHERE channel = 'netcraft' AND status = 'submitted';

-- Proxy event logs - tracks proxy IP checks and rotations
CREATE TABLE IF NOT EXISTS proxy_events (
    id          SERIAL PRIMARY KEY,
    event_type  VARCHAR(50) NOT NULL,   -- 'ip_check', 'rotation', 'error'
    ip_address  TEXT,                   -- populated on ip_check events
    status_code INTEGER,               -- HTTP response status from rotation
    message     TEXT        NOT NULL,   -- Human-readable log message
    created_at  TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_proxy_events_type ON proxy_events (event_type);
CREATE INDEX IF NOT EXISTS idx_proxy_events_created ON proxy_events (created_at DESC);

-- Applied migration history. Fresh installs record the migrations that were
-- already folded into this schema; existing databases use src/migrate.ts.
CREATE TABLE IF NOT EXISTS schema_migrations (
    name         TEXT PRIMARY KEY,
    checksum     TEXT,
    applied_at   TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    execution_ms INTEGER
);

-- Decision-model classification telemetry. Latest result columns live on ads
-- and redirect_destinations; this table stores per-call telemetry history.
CREATE TABLE IF NOT EXISTS decision_model_checks (
    id                                BIGSERIAL PRIMARY KEY,
    screenshot_hash                   TEXT NOT NULL,

    source_type                       TEXT NOT NULL,
    source_id                         TEXT,
    source_url                        TEXT,
    ad_id                             UUID REFERENCES ads(id) ON DELETE SET NULL,
    redirect_destination_id           INTEGER REFERENCES redirect_destinations(id) ON DELETE SET NULL,

    onnx_is_scam                      BOOLEAN,
    onnx_effective_is_scam            BOOLEAN,
    onnx_confidence                   FLOAT,
    onnx_verdict                      TEXT,

    decision_model_target_probability FLOAT,
    decision_model_affiliate_probability FLOAT,
    decision_model_threshold          FLOAT,
    decision_model_is_target          BOOLEAN,
    decision_model_affiliate_is_scareware BOOLEAN,
    decision_model_model              TEXT,
    decision_model_prompt_version     TEXT,
    decision_model_latency_ms         INTEGER,
    decision_model_cost               NUMERIC(12, 8),
    decision_model_error              TEXT,
    decision_model_action             TEXT,
    decision_model_applied            BOOLEAN DEFAULT FALSE,
    decision_model_mode               TEXT,

    verdict_diff                      BOOLEAN,

    created_at                        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_decision_model_checks_hash
    ON decision_model_checks (screenshot_hash);
CREATE INDEX IF NOT EXISTS idx_decision_model_checks_created
    ON decision_model_checks (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_decision_model_checks_diff
    ON decision_model_checks (verdict_diff) WHERE verdict_diff IS TRUE;
CREATE INDEX IF NOT EXISTS idx_decision_model_checks_action
    ON decision_model_checks (decision_model_action, created_at DESC);

-- Web Push notification hunter tables
CREATE TABLE IF NOT EXISTS webpush_subscriptions
(
    id                    SERIAL PRIMARY KEY,
    origin                TEXT        UNIQUE NOT NULL,
    source_hunter         TEXT,
    source_url            TEXT,
    trap_url              TEXT,
    detection_reason      TEXT,
    sw_url                TEXT,
    collector_url         TEXT,
    channel_id            TEXT,
    fcm_endpoint          TEXT,
    status                TEXT        NOT NULL DEFAULT 'pending',
    attempts              INTEGER     NOT NULL DEFAULT 0,
    last_error            TEXT,
    subscribed_at         TIMESTAMPTZ,
    last_push_at          TIMESTAMPTZ,
    push_count            INTEGER     NOT NULL DEFAULT 0,
    click_extracted_count INTEGER     NOT NULL DEFAULT 0,
    scam_count            INTEGER     NOT NULL DEFAULT 0,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT webpush_subscriptions_status_check
        CHECK (status IN ('pending', 'active', 'failed', 'pruned', 'unsubscribed'))
);

CREATE INDEX IF NOT EXISTS idx_webpush_subscriptions_status
    ON webpush_subscriptions (status, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_webpush_subscriptions_channel
    ON webpush_subscriptions (collector_url, channel_id)
    WHERE collector_url IS NOT NULL AND channel_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS webpush_notifications
(
    id                BIGSERIAL PRIMARY KEY,
    subscription_id   INTEGER     REFERENCES webpush_subscriptions (id) ON DELETE SET NULL,
    origin            TEXT        NOT NULL,
    title             TEXT,
    body              TEXT,
    icon_url          TEXT,
    click_url         TEXT,
    extraction_method TEXT        NOT NULL DEFAULT 'none',
    raw_payload       JSONB,
    status            TEXT        NOT NULL DEFAULT 'queued',
    ad_id             UUID        REFERENCES ads (id) ON DELETE SET NULL,
    is_scam           BOOLEAN,
    received_at       TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    processed_at      TIMESTAMPTZ,
    error_message     TEXT,

    CONSTRAINT webpush_notifications_extraction_check
        CHECK (extraction_method IN ('open_window', 'data_field', 'none')),
    CONSTRAINT webpush_notifications_status_check
        CHECK (status IN ('queued', 'processed', 'expired', 'skipped', 'error'))
);

CREATE INDEX IF NOT EXISTS idx_webpush_notifications_status_received
    ON webpush_notifications (status, received_at DESC);

CREATE INDEX IF NOT EXISTS idx_webpush_notifications_origin_received
    ON webpush_notifications (origin, received_at DESC);

-- Go-forward self-hosted infrastructure snapshots (DNS, Team Cymru ASN,
-- authoritative RDAP) captured for scam destinations at discovery and when
-- DNS becomes unresolvable.
CREATE TABLE IF NOT EXISTS destination_infra_snapshots
(
    id                      BIGSERIAL PRIMARY KEY,
    redirect_destination_id INTEGER     NOT NULL REFERENCES redirect_destinations (id) ON DELETE CASCADE,
    snapshot_kind           TEXT        NOT NULL, -- 'discovery' | 'dns_down' | 'manual'
    captured_at             TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Host & classification
    hostname                TEXT        NOT NULL,
    registrable_domain      TEXT,
    is_shared_platform      BOOLEAN     NOT NULL DEFAULT FALSE,
    edge_provider           TEXT,

    -- DNS records
    dns_status              TEXT        NOT NULL, -- 'ok' | 'nxdomain' | 'nodata' | 'error'
    ipv4s                   TEXT[]      NOT NULL DEFAULT '{}',
    ipv6s                   TEXT[]      NOT NULL DEFAULT '{}',
    cnames                  TEXT[]      NOT NULL DEFAULT '{}',
    nameservers             TEXT[]      NOT NULL DEFAULT '{}',
    primary_ip              TEXT,

    -- Team Cymru ASN lookup (from primary_ip)
    asn                     INTEGER,
    as_org                  TEXT,
    country_code            TEXT,
    bgp_prefix              TEXT,

    -- Authoritative RDAP snapshot
    rdap_status             TEXT        NOT NULL, -- 'ok' | 'not_found' | 'skipped_platform' | 'skipped_ip' | 'rate_limited' | 'unsupported_tld' | 'error'
    rdap_http_status        INTEGER,
    rdap_server             TEXT,
    registrar               TEXT,
    registrar_iana_id       TEXT,
    domain_created_at       TIMESTAMPTZ,
    domain_updated_at       TIMESTAMPTZ,
    domain_expires_at       TIMESTAMPTZ,
    epp_statuses            TEXT[]      NOT NULL DEFAULT '{}',
    rdap_nameservers        TEXT[]      NOT NULL DEFAULT '{}',

    error_message           TEXT,

    CONSTRAINT destination_infra_snapshots_kind_check
        CHECK (snapshot_kind IN ('discovery', 'dns_down', 'manual')),
    CONSTRAINT destination_infra_snapshots_unique_dest_kind
        UNIQUE (redirect_destination_id, snapshot_kind)
);

CREATE INDEX IF NOT EXISTS idx_dest_infra_captured_at
    ON destination_infra_snapshots (captured_at DESC);

CREATE INDEX IF NOT EXISTS idx_dest_infra_registrar
    ON destination_infra_snapshots (registrar)
    WHERE snapshot_kind = 'discovery' AND registrar IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_dest_infra_asn
    ON destination_infra_snapshots (asn)
    WHERE snapshot_kind = 'discovery' AND asn IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_dest_infra_edge_provider
    ON destination_infra_snapshots (edge_provider)
    WHERE snapshot_kind = 'discovery' AND edge_provider IS NOT NULL;

-- Go-forward normalized scam phone number tracking and automatic campaign
-- clustering tables.
CREATE TABLE IF NOT EXISTS scam_campaigns
(
    id         SERIAL PRIMARY KEY,
    label      TEXT UNIQUE, -- Optional human nickname; NULL displays as "Campaign #<id>"
    first_seen TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    notes      TEXT
);

CREATE TABLE IF NOT EXISTS destination_fingerprints
(
    redirect_destination_id INTEGER PRIMARY KEY REFERENCES redirect_destinations (id) ON DELETE CASCADE,
    campaign_id             INTEGER REFERENCES scam_campaigns (id) ON DELETE SET NULL,
    match_reason            TEXT,       -- 'phone' | 'cloudflare_ns' | 'platform_env' | 'url_campaign' | 'kit_tokens' | 'html_tlsh' | 'image_dhash' | 'new_campaign'
    matched_value           TEXT,
    kit_tokens              TEXT[]      NOT NULL DEFAULT '{}',
    html_tlsh               TEXT,
    image_dhash             TEXT,
    url_path_template       TEXT,
    url_campaign_id         TEXT,
    cloudflare_ns_pair      TEXT,
    platform_env_key        TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_dest_fingerprints_campaign
    ON destination_fingerprints (campaign_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_dest_fingerprints_cf_ns
    ON destination_fingerprints (cloudflare_ns_pair)
    WHERE cloudflare_ns_pair IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_dest_fingerprints_platform_env
    ON destination_fingerprints (platform_env_key)
    WHERE platform_env_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_dest_fingerprints_url_camp
    ON destination_fingerprints (url_campaign_id)
    WHERE url_campaign_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS destination_phone_numbers
(
    id                      BIGSERIAL PRIMARY KEY,
    redirect_destination_id INTEGER     NOT NULL REFERENCES redirect_destinations (id) ON DELETE CASCADE,
    phone_e164              TEXT        NOT NULL,
    phone_raw               TEXT        NOT NULL,
    source                  TEXT        NOT NULL, -- 'url_param' | 'dom_tel' | 'dom_text' | 'vision_ocr'
    first_seen              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen               TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    seen_count              INTEGER     NOT NULL DEFAULT 1,

    CONSTRAINT destination_phone_numbers_source_check
        CHECK (source IN ('url_param', 'dom_tel', 'dom_text', 'vision_ocr')),
    CONSTRAINT destination_phone_numbers_unique_dest_phone
        UNIQUE (redirect_destination_id, phone_e164)
);

CREATE INDEX IF NOT EXISTS idx_dest_phones_e164
    ON destination_phone_numbers (phone_e164, last_seen DESC);

-- Persistent throttled verification queue for sibling domains discovered in
-- confirmed scam DOM scripts.
CREATE TABLE IF NOT EXISTS sibling_domain_candidates
(
    id                      BIGSERIAL PRIMARY KEY,
    hostname                TEXT        UNIQUE NOT NULL,
    candidate_url           TEXT        NOT NULL,
    source_redirect_id      INTEGER     NOT NULL REFERENCES redirects (id) ON DELETE CASCADE,
    source_destination_id   INTEGER     REFERENCES redirect_destinations (id) ON DELETE SET NULL,
    source_hostname         TEXT        NOT NULL,
    candidate_kind          TEXT        NOT NULL DEFAULT 'dom_sibling',
    depth                   INTEGER     NOT NULL DEFAULT 1,
    status                  TEXT        NOT NULL DEFAULT 'pending',
    status_detail           TEXT,
    attempts                INTEGER     NOT NULL DEFAULT 0,
    promoted_destination_id INTEGER     REFERENCES redirect_destinations (id) ON DELETE SET NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    checked_at              TIMESTAMPTZ,

    CONSTRAINT sibling_domain_candidates_kind_check
        CHECK (candidate_kind IN ('dom_sibling', 'origin_ip')),
    CONSTRAINT sibling_domain_candidates_status_check
        CHECK (status IN ('pending', 'scam', 'clean', 'dead', 'already_known', 'skipped', 'failed'))
);

CREATE INDEX IF NOT EXISTS idx_sibling_candidates_pending
    ON sibling_domain_candidates (created_at ASC)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_sibling_candidates_checked
    ON sibling_domain_candidates (status, checked_at DESC)
    WHERE checked_at IS NOT NULL;
