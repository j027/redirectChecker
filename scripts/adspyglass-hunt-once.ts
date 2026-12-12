/**
 * Run one AdSpyGlass hunt cycle without production side effects.
 *
 * Visits a single --url=<https://...> candidate (or picks a target from
 * adspyglass.json), triggers clicks to catch popunder/tabunder ads, captures
 * screenshots/redirect chains, and runs the local classifier. Does not write
 * ads, send Discord alerts, add redirects, or report externally.
 *
 * Usage:
 *   yarn tsx scripts/adspyglass-hunt-once.ts
 *   yarn tsx scripts/adspyglass-hunt-once.ts --url=https://jable.tv/ --max-clicks=4 --max-popups=2
 */
import "../src/services/hunterService.js";
import { adSpyGlassHunter } from "../src/services/adSpyGlassHunter.js";
import { createAdSpyGlassTarget } from "../src/utils/popunderDetection.js";
import { aiClassifierService } from "../src/services/aiClassifierService.js";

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
  const maxClicks = readNumberArgument("max-clicks", 4);
  const maxPopups = readNumberArgument("max-popups", 2);
  const target = customUrl ? createAdSpyGlassTarget(customUrl) : undefined;

  console.log(
    `AdSpyGlass dry run: target=${target?.url ?? "random from adspyglass.json"}, maxClicks=${maxClicks}, maxPopups=${maxPopups}`,
  );

  await aiClassifierService.init();
  await adSpyGlassHunter.init();
  let exitCode = 0;

  try {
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
