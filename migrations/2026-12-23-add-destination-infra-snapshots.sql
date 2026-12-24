-- Go-forward self-hosted infrastructure snapshots (DNS, Team Cymru ASN,
-- authoritative RDAP) captured for scam destinations at discovery and when
-- DNS becomes unresolvable. No backfill is performed by design.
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
