import { FALLBACK_HILLTOPADS_TARGETS } from "../../utils/popunderDetection.js";
import {
  PopunderHunter,
  type PopunderCapturedAd,
  type PopunderHuntOptions,
  type PopunderHuntResult,
} from "./popunderHunter.js";

export type HilltopAdsHuntOptions = PopunderHuntOptions;
export type HilltopAdsCapturedAd = PopunderCapturedAd;
export type HilltopAdsHuntResult = PopunderHuntResult;

export class HilltopAdsHunter extends PopunderHunter {
  constructor() {
    super({
      hunterType: "hilltopads",
      displayName: "HilltopAds",
      alertType: "hilltopads",
      targetsFile: "hilltopads.json",
      configTargetsKey: "hilltopadsTargets",
      fallbackTargets: FALLBACK_HILLTOPADS_TARGETS,
    });
  }

  async huntHilltopAdsAds(
    options: HilltopAdsHuntOptions = {},
  ): Promise<HilltopAdsHuntResult> {
    return this.huntPopunderAds(options);
  }
}
