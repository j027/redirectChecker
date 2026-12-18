import { FALLBACK_EXOCLICK_TARGETS } from "../../utils/popunderDetection.js";
import {
  PopunderHunter,
  type PopunderCapturedAd,
  type PopunderHuntOptions,
  type PopunderHuntResult,
} from "./popunderHunter.js";

export type ExoClickHuntOptions = PopunderHuntOptions;
export type ExoClickCapturedAd = PopunderCapturedAd;
export type ExoClickHuntResult = PopunderHuntResult;

export class ExoClickHunter extends PopunderHunter {
  constructor() {
    super({
      hunterType: "exoclick",
      displayName: "ExoClick",
      alertType: "exoclick",
      targetsFile: "exoclick.json",
      configTargetsKey: "exoclickTargets",
      fallbackTargets: FALLBACK_EXOCLICK_TARGETS,
    });
  }

  async huntExoClickAds(
    options: ExoClickHuntOptions = {},
  ): Promise<ExoClickHuntResult> {
    return this.huntPopunderAds(options);
  }
}
