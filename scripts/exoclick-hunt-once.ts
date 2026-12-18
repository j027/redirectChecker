/**
 * Run ExoClick hunt cycle(s) without production side effects.
 *
 * Visits a single --url=<https://...> candidate, picks one random target from
 * exoclick.json, or sweeps every target with --all / --urls=<u1,u2,...>.
 * Triggers clicks to catch popunder/tabunder ads, captures screenshots/redirect
 * chains, and runs the local classifier. Does not write ads, send Discord
 * alerts, add redirects, or report externally.
 *
 * Usage:
 *   yarn tsx scripts/exoclick-hunt-once.ts
 *   yarn tsx scripts/exoclick-hunt-once.ts --url=https://example.com/ --max-clicks=3 --max-popups=1
 *   yarn tsx scripts/exoclick-hunt-once.ts --url=https://txxx.com/ --homepage --max-clicks=2 --max-popups=1
 *   yarn tsx scripts/exoclick-hunt-once.ts --all --max-clicks=3 --max-popups=1
 */
import fs from "fs/promises";
import path from "path";
import { exoclickHunter } from "../src/services/hunters/hunterService.js";
import type { ExoClickHuntResult } from "../src/services/hunters/exoclickHunter.js";
import {
  createPopunderTarget,
  resolvePopunderTargets,
  type PopunderTarget,
} from "../src/utils/popunderDetection.js";
import type { PopunderTargetConfig } from "../src/config.js";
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

async function loadAllTargets(): Promise<PopunderTarget[]> {
  const raw = await fs.readFile(path.join(process.cwd(), "exoclick.json"), "utf8");
  const parsed = JSON.parse(raw) as PopunderTargetConfig[];
  return resolvePopunderTargets(parsed);
}

async function main(): Promise<void> {
  const customUrl = readStringArgument("url");
  const customUrls = readStringArgument("urls");
  const sweepAll = hasFlag("all") || Boolean(customUrls);
  const triggerOnHomepage = hasFlag("homepage") ? true : undefined;
  const maxClicks = readNumberArgument("max-clicks", sweepAll ? 3 : 4);
  const maxPopups = readNumberArgument("max-popups", sweepAll ? 1 : 2);

  await aiClassifierService.init();
  await exoclickHunter.init();
  let exitCode = 0;

  try {
    if (sweepAll) {
      const targets = customUrls
        ? resolvePopunderTargets(
            customUrls
              .split(",")
              .map((u) => u.trim())
              .filter(Boolean),
          )
        : await loadAllTargets();
      console.log(
        `ExoClick dry-run sweep: ${targets.length} sites (maxClicks=${maxClicks}, maxPopups=${maxPopups}, homepage=${Boolean(triggerOnHomepage)})\n`,
      );
      const results: ExoClickHuntResult[] = [];

      for (let i = 0; i < targets.length; i++) {
        const target = targets[i];
        console.log(`\n=== [${i + 1}/${targets.length}] ${target.url} ===`);
        const res = await exoclickHunter.huntExoClickAds({
          dryRun: true,
          target,
          maxClicks,
          maxPopups,
          triggerOnHomepage,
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

    const target = customUrl ? createPopunderTarget(customUrl) : undefined;
    console.log(
      `ExoClick dry run: target=${target?.url ?? "random from exoclick.json"}, maxClicks=${maxClicks}, maxPopups=${maxPopups}, homepage=${Boolean(triggerOnHomepage)}`,
    );

    const result = await exoclickHunter.huntExoClickAds({
      dryRun: true,
      target,
      maxClicks,
      maxPopups,
      triggerOnHomepage,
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
