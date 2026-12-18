-- Web Push notification hunter tables:
--   1. webpush_subscriptions: tracks organically discovered push-trap origins
--      and persistent FCM subscriptions in the dedicated inbox browser profile.
--   2. webpush_notifications: queues incoming push notification payloads and
--      extracted click URLs for peak-hours evaluation by WebPushHunter.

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
