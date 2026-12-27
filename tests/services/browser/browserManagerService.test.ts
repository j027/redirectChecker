import { describe, expect, it } from "vitest";
import {
  ALLOW_INSECURE_HTTP_ARGS,
  getBrowserLaunchArgs,
} from "../../../src/services/browser/browserManagerService.js";

describe("getBrowserLaunchArgs", () => {
  it("uses SwiftShader by default", () => {
    expect(getBrowserLaunchArgs("swiftshader")).toEqual([
      "--enable-unsafe-swiftshader",
    ]);
  });

  it("uses ANGLE OpenGL for Mesa", () => {
    expect(getBrowserLaunchArgs("mesa")).toEqual([
      "--use-gl=angle",
      "--use-angle=gl",
      "--ignore-gpu-blocklist",
    ]);
  });

  it("appends HTTPS-First disable args only when allowInsecureHttp is opted in", () => {
    expect(
      getBrowserLaunchArgs("swiftshader", { allowInsecureHttp: true })
    ).toEqual(["--enable-unsafe-swiftshader", ...ALLOW_INSECURE_HTTP_ARGS]);
    expect(
      getBrowserLaunchArgs("mesa", { allowInsecureHttp: false })
    ).toEqual(["--use-gl=angle", "--use-angle=gl", "--ignore-gpu-blocklist"]);
  });
});
