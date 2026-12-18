import { DetectedSignals, hasWeightedSignal } from "./signalService.js";

/** Confidence required when leaning on the classifier alone. */
export const CONFIDENCE_THRESHOLD = 0.80;

/** Lower confidence allowed when strong, independent browser signals agree. */
export const SIGNAL_BACKED_CONFIDENCE_THRESHOLD = 0.55;

export type ScamDecisionReason =
  | "classifier"
  | "signal_override"
  | "drex_rescue"
  | "affiliate_veto"
  | "drex_veto"
  | null;

export type DecisionModelAction =
  | "rescue"
  | "affiliate_suppression"
  | "veto"
  | "uncertain"
  | "agree"
  | "none";

export interface ScamDecision {
  isScam: boolean;
  reason: ScamDecisionReason;
  hasSignal: boolean;
  hasStrongSignals: boolean;
  activeSignalCount: number;
}

/** Probabilities returned by the advisory decision model. */
export interface DecisionModelVerdict {
  targetProbability: number | null;
  affiliateProbability: number | null;
}

export interface DecisionModelPolicy {
  mode: "advisory" | "active";
  strongThreshold: number;
  reviewThreshold: number;
  negativeThreshold?: number;
  actions?: {
    rescue?: boolean;
    affiliateVeto?: boolean;
    blanketVeto?: boolean;
  };
}

export interface DecisionModelAssessment {
  action: DecisionModelAction;
  /** True when the active policy changed the base decision. */
  applied: boolean;
  /** True when the model disagrees with the base decision. */
  wouldChange: boolean;
  isScam: boolean;
  reason: ScamDecisionReason;
}

/**
 * Applies the decision model to the existing classifier + signal decision.
 *
 * Advisory mode never changes the decision. Active mode can:
 * - rescue a non-scam page when the target probability is strong
 * - suppress a scam page when it is clearly affiliate/lead-gen scareware
 * - optionally veto a scam page on a strong negative target score
 */
export function assessDecisionModel(
  base: ScamDecision,
  model: DecisionModelVerdict | null,
  policy: DecisionModelPolicy
): DecisionModelAssessment {
  const noChange: DecisionModelAssessment = {
    action: "none",
    applied: false,
    wouldChange: false,
    isScam: base.isScam,
    reason: base.reason,
  };

  if (model == null || model.targetProbability == null) {
    return noChange;
  }

  const target = model.targetProbability;
  const affiliate = model.affiliateProbability;
  const negativeThreshold = policy.negativeThreshold ?? 0.1;
  const targetStrong = target >= policy.strongThreshold;
  const targetNegative = target <= negativeThreshold;
  const affiliateStrong =
    affiliate != null && affiliate >= policy.strongThreshold;
  const targetUncertain =
    target >= policy.reviewThreshold && target < policy.strongThreshold;

  let action: DecisionModelAction = "none";
  let wouldChange = false;

  if (targetStrong && !base.isScam) {
    action = "rescue";
    wouldChange = true;
  } else if (affiliateStrong && targetNegative && base.isScam) {
    action = "affiliate_suppression";
    wouldChange = true;
  } else if (targetNegative && base.isScam) {
    action = "veto";
    wouldChange = true;
  } else if (targetUncertain) {
    action = "uncertain";
  } else if (targetStrong && base.isScam) {
    action = "agree";
  }

  let isScam = base.isScam;
  let reason = base.reason;
  let applied = false;

  if (policy.mode === "active") {
    const actions = policy.actions ?? {};
    if (action === "rescue" && (actions.rescue ?? true)) {
      isScam = true;
      reason = "drex_rescue";
      applied = true;
    } else if (
      action === "affiliate_suppression" &&
      (actions.affiliateVeto ?? true)
    ) {
      isScam = false;
      reason = "affiliate_veto";
      applied = true;
    } else if (action === "veto" && (actions.blanketVeto ?? false)) {
      isScam = false;
      reason = "drex_veto";
      applied = true;
    }
  }

  return { action, applied, wouldChange, isScam, reason };
}

/** Active page behaviors; hosting location alone is not enough. */
export function countActiveSignals(signals: DetectedSignals): number {
  return (
    Number(signals.fullscreenRequested) +
    Number(signals.keyboardLockRequested) +
    Number(signals.pointerLockRequested) +
    Number(signals.workerBombDetected)
  );
}

/**
 * Strong scam evidence needs two independent categories:
 * suspicious hosting plus at least one active page behavior.
 */
export function hasStrongScamSignals(signals: DetectedSignals): boolean {
  return (
    (signals.isThirdPartyHosting || signals.isIpAddress) &&
    countActiveSignals(signals) >= 1
  );
}

/**
 * Decides whether a classification is actionable. The classifier must always
 * say scam; signals can then either corroborate a high-confidence result or
 * lower the required confidence when the behavioral evidence is strong.
 */
export function decideScam(
  classifierIsScam: boolean,
  confidenceScore: number,
  signals: DetectedSignals
): ScamDecision {
  const hasSignal = hasWeightedSignal(signals);
  const hasStrongSignals = hasStrongScamSignals(signals);
  const activeSignalCount = countActiveSignals(signals);

  if (!classifierIsScam) {
    return {
      isScam: false,
      reason: null,
      hasSignal,
      hasStrongSignals,
      activeSignalCount,
    };
  }

  if (confidenceScore >= CONFIDENCE_THRESHOLD) {
    return {
      isScam: hasSignal,
      reason: hasSignal ? "classifier" : null,
      hasSignal,
      hasStrongSignals,
      activeSignalCount,
    };
  }

  if (
    confidenceScore >= SIGNAL_BACKED_CONFIDENCE_THRESHOLD &&
    hasStrongSignals
  ) {
    return {
      isScam: true,
      reason: "signal_override",
      hasSignal,
      hasStrongSignals,
      activeSignalCount,
    };
  }

  return {
    isScam: false,
    reason: null,
    hasSignal,
    hasStrongSignals,
    activeSignalCount,
  };
}
