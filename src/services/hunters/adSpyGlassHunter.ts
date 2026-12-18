import { FALLBACK_ADSPYGLASS_TARGETS } from "../../utils/popunderDetection.js";
import {
  PopunderHunter,
  type PopunderCapturedAd,
  type PopunderHuntOptions,
  type PopunderHuntResult,
} from "./popunderHunter.js";

export type AdSpyGlassHuntOptions = PopunderHuntOptions;
export type AdSpyGlassCapturedAd = PopunderCapturedAd;
export type AdSpyGlassHuntResult = PopunderHuntResult;

export class AdSpyGlassHunter extends PopunderHunter {
  constructor() {
    super({
      hunterType: "adspyglass",
      displayName: "AdSpyGlass",
      alertType: "adspyglass",
      targetsFile: "adspyglass.json",
      configTargetsKey: "adspyglassTargets",
      fallbackTargets: FALLBACK_ADSPYGLASS_TARGETS,
    });
  }

  async huntAdSpyGlassAds(
    options: AdSpyGlassHuntOptions = {},
  ): Promise<AdSpyGlassHuntResult> {
    return this.huntPopunderAds(options);
  }
}
