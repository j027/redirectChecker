import {
  ChatInputCommandInteraction,
  RESTPostAPIChatInputApplicationCommandsJSONBody,
} from "discord.js";
import { addCommand } from "./add.js";
import { statusCommand } from "./status.js";
import { removeCommand } from "./remove.js";
import { takedownStatusCommand } from "./takedownStatus.js";
import { hunterLogsCommand } from "./hunterLogs.js";
import { adsCommand } from "./ads.js";
import { redirectLogsCommand } from "./redirectLogs.js";
import { scamStatsDailyCommand } from "./scamStatsDaily.js";
import { scamStatsMonthlyCommand } from "./scamStatsMonthly.js";
import { abuseReportsCommand } from "./abuseReports.js";
import { reportLogCommand } from "./reportLog.js";
import { reportStatsCommand } from "./reportStats.js";
import { infraStatsCommand } from "./infraStats.js";
import { campaignsCommand } from "./campaigns.js";
import { reportFollowupsCommand } from "./reportFollowups.js";
import { reportIssueReviewCommand } from "./reportIssueReview.js";
import { proxyCommand } from "./proxy.js";

export type CommandDefinition = {
  execute(interaction: ChatInputCommandInteraction): Promise<void>;
  command: RESTPostAPIChatInputApplicationCommandsJSONBody;
};

export const commands: CommandDefinition[] = [
  addCommand,
  statusCommand,
  removeCommand,
  takedownStatusCommand,
  hunterLogsCommand,
  adsCommand,
  redirectLogsCommand,
  scamStatsDailyCommand,
  scamStatsMonthlyCommand,
  abuseReportsCommand,
  reportLogCommand,
  reportStatsCommand,
  infraStatsCommand,
  campaignsCommand,
  reportFollowupsCommand,
  reportIssueReviewCommand,
  proxyCommand
];
