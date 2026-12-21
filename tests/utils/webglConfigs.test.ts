import { describe, expect, it } from "vitest";
import {
  WEBGL_CONFIGS,
  getRandomWebGLConfig,
} from "../../src/utils/webglConfigs.js";

const VENDOR_RE = /^Google Inc\. \((Intel|NVIDIA|AMD)\)$/;
const RENDERER_RE =
  /^ANGLE \((Intel|NVIDIA|AMD), .+ \(0x[0-9a-fA-F]{4,8}\) Direct3D11 vs_5_0 ps_5_0, D3D11\)$/;
const DISALLOWED_RE =
  /swiftshader|llvmpipe|basic render|warp|parallels|vmware|virtualbox|remote desktop/i;

describe("webglConfigs", () => {
  it("contains only authentic Windows Chrome hardware Direct3D11 ANGLE strings with PCI IDs", () => {
    expect(WEBGL_CONFIGS.length).toBeGreaterThan(50);

    for (const entry of WEBGL_CONFIGS) {
      const vendorMatch = VENDOR_RE.exec(entry.vendor);
      const rendererMatch = RENDERER_RE.exec(entry.renderer);
      expect(vendorMatch, `invalid vendor: ${entry.vendor}`).not.toBeNull();
      expect(
        rendererMatch,
        `invalid renderer: ${entry.renderer}`
      ).not.toBeNull();
      expect(vendorMatch?.[1]).toBe(rendererMatch?.[1]);
      expect(DISALLOWED_RE.test(entry.renderer)).toBe(false);
      expect(entry.weight).toBeGreaterThan(0);
    }
  });

  it("samples distinct vendor/renderer pairs respecting weights without leaking weight property", () => {
    const first = getRandomWebGLConfig(() => 0);
    const last = getRandomWebGLConfig(() => 0.999999);

    expect(first).toEqual({
      vendor: WEBGL_CONFIGS[0].vendor,
      renderer: WEBGL_CONFIGS[0].renderer,
    });
    expect(last).toEqual({
      vendor: WEBGL_CONFIGS[WEBGL_CONFIGS.length - 1].vendor,
      renderer: WEBGL_CONFIGS[WEBGL_CONFIGS.length - 1].renderer,
    });
    expect("weight" in first).toBe(false);
  });

  it("favors Intel/NVIDIA/AMD market share roughly matching the weights", () => {
    const totalWeight = WEBGL_CONFIGS.reduce((s, e) => s + e.weight, 0);
    const intelShare =
      WEBGL_CONFIGS.filter((e) => e.vendor === "Google Inc. (Intel)").reduce(
        (s, e) => s + e.weight,
        0
      ) / totalWeight;
    expect(intelShare).toBeGreaterThan(0.5);
    expect(intelShare).toBeLessThan(0.75);
  });
});
