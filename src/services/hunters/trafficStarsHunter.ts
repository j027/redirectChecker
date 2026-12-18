import { FALLBACK_TRAFFICSTARS_TARGETS } from "../../utils/popunderDetection.js";
import {
  PopunderHunter,
  type PopunderCapturedAd,
  type PopunderHuntOptions,
  type PopunderHuntResult,
} from "./popunderHunter.js";

export type TrafficStarsHuntOptions = PopunderHuntOptions;
export type TrafficStarsCapturedAd = PopunderCapturedAd;
export type TrafficStarsHuntResult = PopunderHuntResult;

export class TrafficStarsHunter extends PopunderHunter {
  constructor() {
    super({
      hunterType: "trafficstars",
      displayName: "TrafficStars",
      alertType: "trafficstars",
      targetsFile: "trafficstars.json",
      configTargetsKey: "trafficstarsTargets",
      fallbackTargets: FALLBACK_TRAFFICSTARS_TARGETS,
    });
  }

  async huntTrafficStarsAds(
    options: TrafficStarsHuntOptions = {},
  ): Promise<TrafficStarsHuntResult> {
    return this.huntPopunderAds(options);
  }
}
