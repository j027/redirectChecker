-- Go-forward normalized scam phone number tracking and automatic campaign
-- clustering tables. No backfill is performed by design.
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
