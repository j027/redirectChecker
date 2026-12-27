import { Events } from "discord.js";
import { setTimeout } from "timers/promises";
import { HUNTER_NAMES, isHunterEnabled, readConfig } from "./config.js";
import { commands } from "./commands/commands.js";
import { decisionModelService } from "./services/classification/decisionModelService.js";
import {
  handleNetcraftIssueButton,
  isNetcraftIssueButton,
} from "./commands/reportIssueReview.js";
import {
  handleCampaignComponent,
  isCampaignComponent,
} from "./commands/campaigns.js";
import { closePool } from "./dbPool.js";
import { discordClient } from "./discordClient.js";
import { deployCommands } from "./deployCommands.js";
import {
  startRedirectChecker,
  stopRedirectChecker,
  startTakedownMonitor,
  stopTakedownMonitor,
  startReportFollowupMonitor,
  stopReportFollowupMonitor,
  startAdHunter,
  stopAdHunter,
  startRedirectPruner,
  stopRedirectPruner,
  startEventLogPruner,
  stopEventLogPruner,
  startHashListSync,
  stopHashListSync,
  startMsrcRetrySweep,
  stopMsrcRetrySweep,
  startSiblingDiscoveryWorker,
  stopSiblingDiscoveryWorker
} from "./services/core/schedulerService.js";
import { browserReportService } from "./services/reporting/browserReportService.js";
import { chromeUnsafeSiteReportService } from "./services/reporting/chromeUnsafeSiteReportService.js";
import { browserRedirectService} from "./services/redirects/browserRedirectService.js";
import { aiClassifierService } from "./services/classification/aiClassifierService.js";
import { hunterService } from "./services/hunters/hunterService.js";
import { webPushInboxService } from "./services/hunters/webPushInboxService.js";
import { BrowserManagerService } from "./services/browser/browserManagerService.js";
import { initializeGoogleWebRiskClient } from "./services/reporting/webRiskClientService.js";
import { initSafeBrowsingV5 } from "./services/takedowns/safeBrowsingV5Service.js";
import { getLatestChromeVersion } from "./services/browser/chromeUserAgentService.js";
import { sendSystemAlert } from "./services/core/alertService.js";
import {
  checkWebGL,
  formatWebGLErrorForAlert,
} from "./services/browser/webglCheckService.js";
import {
  setDiscordReady,
  setWebGLStatus,
  startHealthServer,
  stopHealthServer,
} from "./services/core/healthService.js";

/**
 * Compares installed system Chrome version against latest stable Chrome.
 * Logs a warning if they differ by more than 1 major version.
 */
async function checkChromeVersionDrift(): Promise<void> {
  try {
    const browser = await BrowserManagerService.createBrowser(true);
    const systemVersion = browser.version();
    await browser.close();

    const majorMatch = systemVersion.match(/(\d+)\./);
    const systemMajor = majorMatch ? parseInt(majorMatch[1]) : NaN;
    if (Number.isNaN(systemMajor)) {
      console.error(`Could not parse system Chrome version from "${systemVersion}"`);
      return;
    }

    const stableMajor = await getLatestChromeVersion();
    const drift = stableMajor - systemMajor;

    if (drift > 1) {
      console.warn(`⚠️  CHROME VERSION DRIFT: system Chrome ${systemMajor}, stable Chrome ${stableMajor} (${drift} versions behind). Rebuild the container image to avoid bot detection.`);
    } else {
      console.log(`Chrome version check OK: system ${systemMajor}, stable ${stableMajor}`);
    }
  } catch (error) {
    console.error("Failed to check Chrome version drift:", error);
  }
}

async function deployCommandsWithRetry(): Promise<void> {
  const retryDelays = [5000, 15000];

  for (let attempt = 1; ; attempt++) {
    try {
      await deployCommands();
      return;
    } catch (error) {
      if (attempt > retryDelays.length) {
        console.warn(
          `Failed to reload application commands after ${attempt} attempts (continuing to login with previous registrations):`,
          error,
        );
        return;
      }
      console.warn(
        `Failed to reload application commands (attempt ${attempt}/${retryDelays.length + 1}), retrying in ${retryDelays[attempt - 1] / 1000}s:`,
        error,
      );
      await setTimeout(retryDelays[attempt - 1]);
    }
  }
}

async function initializeServices() {
  const config = await readConfig();
  const enabledHunters = HUNTER_NAMES.filter((hunter) => isHunterEnabled(config, hunter));

  await aiClassifierService.init();
  await browserReportService.init();
  await browserReportService.reconcileQueuedReports();
  await chromeUnsafeSiteReportService.init();
  await chromeUnsafeSiteReportService.reconcileQueuedReports();
  await browserRedirectService.init();
  await hunterService.init(false, enabledHunters);
  await initializeGoogleWebRiskClient();
  await initSafeBrowsingV5();
  
  startRedirectChecker();
  startTakedownMonitor();
  startReportFollowupMonitor();
  startAdHunter(enabledHunters);
  startRedirectPruner();
  startEventLogPruner();
  startHashListSync();
  startMsrcRetrySweep();
  startSiblingDiscoveryWorker();
}

async function shutdownServices() {
  stopAdHunter();
  stopRedirectChecker();
  stopTakedownMonitor();
  stopReportFollowupMonitor();
  stopRedirectPruner();
  stopEventLogPruner();
  stopHashListSync();
  stopMsrcRetrySweep();
  stopSiblingDiscoveryWorker();

  console.log("Waiting for operations to cancel...");
  await setTimeout(5000); // wait for 5 seconds to allow operations to cancel
  // if you don't wait long enough, the bot will take a super long time to shut down

  const closes = [];
  closes.push(aiClassifierService.close());
  closes.push(browserReportService.close());
  closes.push(chromeUnsafeSiteReportService.close());
  closes.push(browserRedirectService.close());
  closes.push(hunterService.close());
  closes.push(webPushInboxService.stop());
  closes.push(closePool());

  await Promise.all(closes);
  await stopHealthServer();
}

const isTestMode = process.env.NODE_ENV === 'test';
let isShuttingDown = false;

async function main() {
  // do not start up the bot in test mode
  if (isTestMode) {
    return;
  }

  console.log("Starting up...");
  startHealthServer();
  const { token } = await readConfig();

  discordClient.on(Events.ClientReady, () => {
    setDiscordReady(true);
  });
  discordClient.on(Events.ShardDisconnect, () => {
    setDiscordReady(false);
  });
  discordClient.on(Events.ShardReconnecting, () => {
    setDiscordReady(false);
  });
  discordClient.on(Events.ShardResume, () => {
    setDiscordReady(true);
  });

  await initializeServices();
  await checkChromeVersionDrift();
  await deployCommandsWithRetry();

  // Log in to Discord with your client's token
  console.log("Logging into discord");
  await discordClient.login(token);

  console.log("Logged in and ready to go");

  if (isShuttingDown) {
    console.log("Skipping startup WebGL check because shutdown is in progress");
    return;
  }

  const webgl = await checkWebGL();
  if (isShuttingDown) {
    console.log(
      "Ignoring startup WebGL check result because shutdown is in progress"
    );
    return;
  }
  setWebGLStatus(webgl.status, webgl.actualRenderer);

  if (
    webgl.status !== "ok" ||
    webgl.rendererMismatch ||
    webgl.spoofMismatch
  ) {
    console.error("WebGL CHECK FAILED:", webgl);
    await sendSystemAlert({
      title: "⚠️ WebGL CHECK FAILED",
      description:
        "The startup WebGL check failed. Scam classification and browser signals may be degraded.",
      color: 0xff0000,
      fields: [
        {
          name: "Expected Renderer",
          value: webgl.expectedRenderer,
          inline: true,
        },
        {
          name: "Actual Renderer",
          value: webgl.actualRenderer ?? "unknown",
          inline: true,
        },
        {
          name: "Vendor",
          value: webgl.actualVendor ?? "unknown",
          inline: true,
        },
        {
          name: "WebGL Version",
          value: webgl.actualVersion ?? "unknown",
          inline: true,
        },
        {
          name: "Max Texture Size",
          value: String(webgl.maxTextureSize ?? "unknown"),
          inline: true,
        },
        {
          name: "Spoof Check",
          value: webgl.spoofMismatch ? "FAILED" : "ok",
          inline: true,
        },
        {
          name: "Renderer Mismatch",
          value: webgl.rendererMismatch ? "yes" : "no",
          inline: true,
        },
        {
          name: "Error",
          value: formatWebGLErrorForAlert(webgl.error),
          inline: false,
        },
      ],
    });
  } else {
    console.log(
      `WebGL check OK: ${webgl.actualRenderer} | spoofed ${webgl.spoofedVendor} / ${webgl.spoofedRenderer}`
    );
  }

  void decisionModelService.verifyConfiguredModels();

  discordClient.on(Events.InteractionCreate, async (interaction) => {
    if (interaction.isButton() && isNetcraftIssueButton(interaction.customId)) {
      try {
        await handleNetcraftIssueButton(interaction);
      } catch (error) {
        console.error(`Error handling button ${interaction.customId}:`, error);
        try {
          const content = "There was an error while processing that review action!";
          if (interaction.replied || interaction.deferred) {
            await interaction.followUp({ content, flags: "Ephemeral" });
          } else {
            await interaction.reply({ content, flags: "Ephemeral" });
          }
        } catch (replyError) {
          console.error(`Failed to report button error to Discord: ${replyError}`);
        }
      }
      return;
    }

    if (
      (interaction.isButton() || interaction.isStringSelectMenu()) &&
      isCampaignComponent(interaction.customId)
    ) {
      try {
        await handleCampaignComponent(interaction);
      } catch (error) {
        console.error(
          `Error handling campaign component ${interaction.customId}:`,
          error
        );
        try {
          const content =
            "There was an error while updating the campaign view!";
          if (interaction.replied || interaction.deferred) {
            await interaction.followUp({ content, flags: "Ephemeral" });
          } else {
            await interaction.reply({ content, flags: "Ephemeral" });
          }
        } catch (replyError) {
          console.error(
            `Failed to report campaign component error to Discord: ${replyError}`
          );
        }
      }
      return;
    }

    if (!interaction.isChatInputCommand()) return;

    const command = commands.find(
      (it) => it.command.name === interaction.commandName,
    );

    if (!command) {
      console.error(
        `No command matching ${interaction.commandName} was found.`,
      );
      return;
    }

    try {
      await command.execute(interaction);
    } catch (error) {
      console.error(`Error executing /${interaction.commandName}:`, error);
      try {
        const content = "There was an error while executing this command!";
        const ephemeral = interaction.ephemeral ?? false;
        if (interaction.replied || interaction.deferred) {
          await interaction.followUp({ content, ephemeral });
        } else {
          await interaction.reply({ content, ephemeral });
        }
      } catch (replyError) {
        console.error(`Failed to report command error to Discord: ${replyError}`);
      }
    }
  });

  // Without a listener, an 'error' event on the client crashes the process.
  discordClient.on(Events.Error, (error) => {
    console.error(`Discord client error: ${error}`);
  });
}

async function gracefulShutdown() {
  if (isTestMode || isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  
  console.log("Shutting down gracefully...");
  await shutdownServices();
  await discordClient.destroy();
  process.exit(0);
}

process.on("SIGINT", gracefulShutdown);
process.on("SIGTERM", gracefulShutdown);

process.on("unhandledRejection", (reason) => {
  console.error("Unhandled promise rejection (not crashing):", reason);
});

main().catch((error) => {
  console.error("Fatal startup error:", error);
  process.exit(1);
});
