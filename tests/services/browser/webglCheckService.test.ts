import { describe, expect, it } from "vitest";
import { formatWebGLErrorForAlert } from "../../../src/services/browser/webglCheckService.js";

describe("formatWebGLErrorForAlert", () => {
  it('returns "none" for empty or undefined errors', () => {
    expect(formatWebGLErrorForAlert(undefined)).toBe("none");
    expect(formatWebGLErrorForAlert("")).toBe("none");
    expect(formatWebGLErrorForAlert("   ")).toBe("none");
  });

  it("returns short errors unchanged", () => {
    expect(formatWebGLErrorForAlert("WebGL context unavailable")).toBe(
      "WebGL context unavailable"
    );
  });

  it("preserves root-cause stderr lines when a Playwright launch log exceeds 1024 chars", () => {
    const giantFlags = Array.from({ length: 40 }, (_, i) => `--some-long-chrome-flag-${i}=value`).join(" ");
    const error = [
      "browserType.launch: Target page, context or browser has been closed",
      "Browser logs:",
      "",
      `<launching> /opt/google/chrome/chrome ${giantFlags} --enable-unsafe-swiftshader --no-startup-window`,
      "<launched> pid=1384",
      "[pid=1384][err] [1210/011502.370648:WARNING:chrome/app/chrome_main_linux.cc:84] Read channel stable from /opt/google/chrome/CHROME_VERSION_EXTRA",
      "[pid=1384][err] [1384:1493:1210/011503.463600:ERROR:dbus/bus.cc:405] Failed to connect to the bus: Failed to connect to socket /run/dbus/system_bus_socket: No such file or directory",
      "[pid=1384][err] [1384:1493:1210/011503.464100:ERROR:dbus/bus.cc:405] Failed to connect to the bus: Could not parse server address",
      "[pid=1384] <gracefully close start>",
      "[pid=1384][err] [1548:1548:1210/011504.568327:ERROR:ui/gl/angle_platform_impl.cc:34] Display.cpp:1610 (initialize): ANGLE Display::initialize error 12289: Could not open the default X display.",
      "[pid=1384][err] [1548:1548:1210/011504.601267:ERROR:ui/gl/angle_platform_impl.cc:34] Display.cpp:1610 (initialize): ANGLE Display::initialize error 12289: Could not open the default X display.",
      "[pid=1384][err] [1548:1548:1210/011504.912728:ERROR:ui/ozone/common/gl_ozone_egl.cc:26] GLDisplayEGL::Initialize failed.",
      "[pid=1384][err] [1548:1548:1210/011504.965338:ERROR:components/viz/service/main/viz_main_impl.cc:192] Exiting GPU process due to errors during initialization",
      "Call log:",
      `  - <launching> /opt/google/chrome/chrome ${giantFlags} --enable-unsafe-swiftshader --no-startup-window`,
      "  - <launched> pid=1384",
    ].join("\n");

    expect(error.length).toBeGreaterThan(1024);

    const formatted = formatWebGLErrorForAlert(error);
    expect(formatted.length).toBeLessThanOrEqual(1024);
    expect(formatted).toContain(
      "browserType.launch: Target page, context or browser has been closed"
    );
    expect(formatted).toContain("<launching> /opt/google/chrome/chrome (args omitted)");
    expect(formatted).toContain("Could not open the default X display.");
    expect(formatted).toContain("Exiting GPU process due to errors during initialization");
    expect(formatted).not.toContain("dbus/bus.cc");
    expect(formatted).not.toContain("--some-long-chrome-flag-0");
  });

  it("keeps Call log error lines when Browser logs only has a banner", () => {
    const giantFlags = Array.from({ length: 40 }, (_, i) => `--flag-${i}=abcdef123456`).join(" ");
    const error = [
      "browserType.launch: Target page, context or browser has been closed",
      "Browser logs:",
      "",
      "Call log:",
      `  - <launching> /opt/google/chrome/chrome ${giantFlags}`,
      "  - <launched> pid=1596",
      "  - [pid=1596][err] [1596:1596:1210/011506.356687:ERROR:ui/ozone/platform/x11/ozone_platform_x11.cc:259] Missing X server or $DISPLAY",
      "  - [pid=1596][err] [1596:1596:1210/011506.356753:ERROR:ui/aura/env.cc:262] The platform failed to initialize.  Exiting.",
      "  - [pid=1596] <process did exit: exitCode=1, signal=null>",
    ].join("\n");

    const formatted = formatWebGLErrorForAlert(error);
    expect(formatted.length).toBeLessThanOrEqual(1024);
    expect(formatted).toContain("Missing X server or $DISPLAY");
    expect(formatted).toContain("<process did exit: exitCode=1, signal=null>");
  });

  it("truncates long single-line errors to maxLength", () => {
    const longSingleLine = "x".repeat(1500);
    const formatted = formatWebGLErrorForAlert(longSingleLine, 1024);
    expect(formatted.length).toBe(1024);
    expect(formatted.endsWith("...")).toBe(true);
  });
});
