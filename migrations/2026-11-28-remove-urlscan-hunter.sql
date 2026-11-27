-- The URLScan firehose hunter was retired. The reporting integration that
-- submits individual scam URLs to URLScan remains in reportService.ts; only the
-- hunter's collected data and daily scan counters are removed here.
DROP TABLE IF EXISTS urlscan_reports;
DROP TABLE IF EXISTS urlscan_scan_stats;
