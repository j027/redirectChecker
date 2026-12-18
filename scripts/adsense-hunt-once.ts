/**
 * Run one AdSense hunt cycle without production side effects.
 *
 * Visits the default target (123greetings) or a custom --url=<https://...>
 * candidate, extracts GPT/AdSense ad links, closes the publisher page
 * immediately, visits up to --max-ads links, and runs the local classifier.
 * Does not write ads, send Discord alerts, add redirects, or report externally.
 *
 * Usage:
 *   yarn tsx scripts/adsense-hunt-once.ts
 *   yarn tsx scripts/adsense-hunt-once.ts --url=https://www.dictionary.com/ --max-ads=2
 */
import "../src/services/hunters/hunterService.js";
import {
  adsenseHunter,
  createAdsenseTarget,
} from "../src/services/hunters/adsenseHunter.js";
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

async function main(): Promise<void> {
  const customUrl = readStringArgument("url");
  const maxAds = readNumberArgument("max-ads", 3);
  const target = customUrl ? createAdsenseTarget(customUrl) : undefined;

  console.log(
    `AdSense dry run: target=${target?.url ?? "default (config/123greetings)"}, maxAds=${maxAds}`
  );

  await aiClassifierService.init();
  await adsenseHunter.init();
  let exitCode = 0;

  try {
    const result = await adsenseHunter.huntAdsenseAds({
      dryRun: true,
      target,
      maxAds,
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
