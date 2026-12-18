import { FALLBACK_CLICKADILLA_TARGETS } from "../../utils/popunderDetection.js";
import {
  PopunderHunter,
  type PopunderCapturedAd,
  type PopunderHuntOptions,
  type PopunderHuntResult,
} from "./popunderHunter.js";

export type ClickAdillaHuntOptions = PopunderHuntOptions;
export type ClickAdillaCapturedAd = PopunderCapturedAd;
export type ClickAdillaHuntResult = PopunderHuntResult;

export class ClickAdillaHunter extends PopunderHunter {
  constructor() {
    super({
      hunterType: "clickadilla",
      displayName: "ClickAdilla",
      alertType: "clickadilla",
      targetsFile: "clickadilla.json",
      configTargetsKey: "clickadillaTargets",
      fallbackTargets: FALLBACK_CLICKADILLA_TARGETS,
    });
  }

  async huntClickAdillaAds(
    options: ClickAdillaHuntOptions = {},
  ): Promise<ClickAdillaHuntResult> {
    return this.huntPopunderAds(options);
  }
}
