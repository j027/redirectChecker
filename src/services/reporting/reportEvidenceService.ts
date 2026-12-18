import crypto from "crypto";
import { promises as fs } from "fs";
import path from "path";
import pool from "../../dbPool.js";

const EVIDENCE_ROOT = path.join(process.cwd(), "data", "evidence");
const SCREENSHOT_DIR = path.join(EVIDENCE_ROOT, "screenshots");

export interface StoredEvidence {
  sha256: string;
  path: string;
  mimeType: string;
  bytes: number;
  capturedAt: string;
}

/**
 * Writes a screenshot to the content-addressed evidence store. The database
 * stores the relative path only; evidence is never stored as a blob.
 */
export async function storeReportScreenshot(
  screenshot: Buffer,
  capturedAt: Date = new Date()
): Promise<StoredEvidence | null> {
  if (screenshot.length === 0) {
    return null;
  }

  try {
    const sha256 = crypto.createHash("sha256").update(screenshot).digest("hex");
    await fs.mkdir(SCREENSHOT_DIR, { recursive: true });
    const absolutePath = path.join(SCREENSHOT_DIR, `${sha256}.png`);

    try {
      await fs.writeFile(absolutePath, screenshot, { flag: "wx" });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") {
        throw error;
      }
    }

    return {
      sha256,
      path: path.relative(process.cwd(), absolutePath),
      mimeType: "image/png",
      bytes: screenshot.length,
      capturedAt: capturedAt.toISOString(),
    };
  } catch (error) {
    console.error(`Failed to store report screenshot: ${error}`);
    return null;
  }
}

/**
 * Links stored evidence to the report submission that produced it. Called
 * only for redirect-checker reports, so hunter screenshots are not retained.
 */
export async function createReportEvidence(
  reportSubmissionId: number,
  evidence: StoredEvidence,
  metadata: Record<string, unknown> = {}
): Promise<void> {
  try {
    await pool.query(
      `INSERT INTO report_evidence
         (report_submission_id, kind, sha256, path, mime_type, bytes,
          captured_at, metadata)
       VALUES ($1, 'screenshot', $2, $3, $4, $5, $6, $7)
       ON CONFLICT (report_submission_id, kind) DO NOTHING`,
      [
        reportSubmissionId,
        evidence.sha256,
        evidence.path,
        evidence.mimeType,
        evidence.bytes,
        evidence.capturedAt,
        JSON.stringify(metadata),
      ]
    );
  } catch (error) {
    console.error(
      `Failed to record report evidence for submission ${reportSubmissionId}: ${error}`
    );
  }
}

export function evidenceMetadataFromContext(
  metadata: Record<string, unknown> | undefined
): StoredEvidence | null {
  if (metadata == null) {
    return null;
  }

  const sha256 = metadata.screenshot_sha256;
  const pathValue = metadata.screenshot_path;
  const capturedAt = metadata.screenshot_captured_at;
  if (
    typeof sha256 !== "string" ||
    typeof pathValue !== "string" ||
    typeof capturedAt !== "string"
  ) {
    return null;
  }

  return {
    sha256,
    path: pathValue,
    mimeType: "image/png",
    bytes:
      typeof metadata.screenshot_bytes === "number"
        ? metadata.screenshot_bytes
        : 0,
    capturedAt,
  };
}
