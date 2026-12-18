/**
 * Run AdSpyGlass hunt cycle(s) without production side effects.
 *
 * Visits a single --url=<https://...> candidate, picks one random target from
 * adspyglass.json, or sweeps every target with --all. Triggers clicks to catch
 * popunder/tabunder ads, captures screenshots/redirect chains, and runs the
 * local classifier. Does not write ads, send Discord alerts, add redirects, or
 * report externally.
 *
 * Usage:
 *   yarn tsx scripts/adspyglass-hunt-once.ts
 *   yarn tsx scripts/adspyglass-hunt-once.ts --url=https://www.kaizty.com/ --max-clicks=3 --max-popups=1
 *   yarn tsx scripts/adspyglass-hunt-once.ts --all --max-clicks=3 --max-popups=1
 */
import fs from "fs/promises";
import path from "path";
import { adSpyGlassHunter } from "../src/services/hunters/hunterService.js";
import type { AdSpyGlassHuntResult } from "../src/services/hunters/adSpyGlassHunter.js";
import {
  createAdSpyGlassTarget,
  resolveAdSpyGlassTargets,
  type AdSpyGlassTarget,
} from "../src/utils/popunderDetection.js";
import type { AdSpyGlassTargetConfig } from "../src/config.js";
import { aiClassifierService } from "../src/services/classification/aiClassifierService.js";

function readStringArgument(name: string): string | undefined {
  const prefix = `--${name}=`;
  const argument = process.argv.find((value) => value.startsWith(prefix));
  return argument ? argument.slice(prefix.length).trim() : undefined;
}

function readNumberArgument(name: string, fallback: number): number {
  const raw = readStringArgument(name);
  if (!raw) return fallback;
  const value = Number.parseInt(raw, 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

function hasFlag(name: string): boolean {
  return process.argv.includes(`--${name}`);
}

async function loadAllTargets(): Promise<AdSpyGlassTarget[]> {
  const raw = await fs.readFile(path.join(process.cwd(), "adspyglass.json"), "utf8");
  const parsed = JSON.parse(raw) as AdSpyGlassTargetConfig[];
  return resolveAdSpyGlassTargets(parsed);
}

async function main(): Promise<void> {
  const customUrl = readStringArgument("url");
  const customUrls = readStringArgument("urls");
  const sweepAll = hasFlag("all") || Boolean(customUrls);
  const maxClicks = readNumberArgument("max-clicks", sweepAll ? 3 : 4);
  const maxPopups = readNumberArgument("max-popups", sweepAll ? 1 : 2);

  await aiClassifierService.init();
  await adSpyGlassHunter.init();
  let exitCode = 0;

  try {
    if (sweepAll) {
      const targets = customUrls
        ? resolveAdSpyGlassTargets(
            customUrls
              .split(",")
              .map((u) => u.trim())
              .filter(Boolean),
          )
        : await loadAllTargets();
      console.log(
        `AdSpyGlass dry-run sweep: ${targets.length} sites (maxClicks=${maxClicks}, maxPopups=${maxPopups})\n`,
      );
      const results: AdSpyGlassHuntResult[] = [];

      for (let i = 0; i < targets.length; i++) {
        const target = targets[i];
        console.log(`\n=== [${i + 1}/${targets.length}] ${target.url} ===`);
        const res = await adSpyGlassHunter.huntAdSpyGlassAds({
          dryRun: true,
          target,
          maxClicks,
          maxPopups,
        });
        results.push(res);
      }

      console.log("\n================ SWEEP SUMMARY ================");
      for (const r of results) {
        const tag =
          r.status === "failed"
            ? "FAIL   "
            : r.ads.length > 0
              ? "AD_OK  "
              : r.popupsCaptured > 0
                ? "POPUP  "
                : "NO_POP ";
        const detail =
          r.status === "failed"
            ? r.reason ?? "error"
            : r.ads.length > 0
              ? `${r.ads[0].initialUrl} -> ${r.ads[0].finalUrl} (hops=${r.ads[0].redirectionPath.length}, conf=${r.ads[0].confidenceScore.toFixed(2)})`
              : `popups=${r.popupsCaptured}, ads=${r.ads.length}`;
        console.log(`[${tag}] ${r.url.padEnd(36)} ${detail}`);
      }
      const working = results.filter((r) => r.ads.length > 0 || r.popupsCaptured > 0);
      console.log(`\nWorking: ${working.length}/${results.length}`);
      return;
    }

    const target = customUrl ? createAdSpyGlassTarget(customUrl) : undefined;
    console.log(
      `AdSpyGlass dry run: target=${target?.url ?? "random from adspyglass.json"}, maxClicks=${maxClicks}, maxPopups=${maxPopups}`,
    );

    const result = await adSpyGlassHunter.huntAdSpyGlassAds({
      dryRun: true,
      target,
      maxClicks,
      maxPopups,
    });

    console.log("\nDry-run result:");
    console.log(JSON.stringify(result, null, 2));

    if (result.status === "failed") {
      exitCode = 1;
    }
  } catch (error) {
    console.error(error);
    exitCode = 1;
  } finally {
    process.exit(exitCode);
  }
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
