import { describe, expect, it } from "vitest";
import {
  canonicalizePornhubAdUrl,
  extractPornhubClickUrl,
} from "../../../src/utils/urlUtils.js";

describe("extractPornhubClickUrl", () => {
  it("extracts href from standard HTML image banners and decodes &amp;", () => {
    const html = `<!DOCTYPE html><html><body><a href="https://www.pornhub.com/_xa/deep_click?h=abc&amp;url=https%3A%2F%2Fexample.com%2Flanding&amp;vf=123" target="_blank"><img src="banner.jpg" /></a></body></html>`;
    expect(extractPornhubClickUrl(html)).toBe(
      "https://www.pornhub.com/_xa/deep_click?h=abc&url=https%3A%2F%2Fexample.com%2Flanding&vf=123"
    );
  });

  it("extracts href regardless of attribute ordering or quote style", () => {
    const html = `<a target='_blank' rel="nofollow" href='https://www.pornhub.com/_xa/deep_click?url=https%3A%2F%2Fexample.com%2F'>click</a>`;
    expect(extractPornhubClickUrl(html)).toBe(
      "https://www.pornhub.com/_xa/deep_click?url=https%3A%2F%2Fexample.com%2F"
    );
  });

  it("extracts ClickThrough URL from VAST 2.0 video_banner XML with CDATA", () => {
    const vast = `<?xml version="1.0" encoding="UTF-8"?>
<VAST version="2.0">
  <Ad id="1071015221">
    <InLine>
      <Creatives>
        <Creative>
          <Linear>
            <VideoClicks>
              <ClickThrough><![CDATA[https://www.pornhub.com/_xa/deep_click?h=8339&url=https%253A%252F%252Fexample.com%252Fin%252F%253Ftrack%253DPH&vf=43a2]]></ClickThrough>
            </VideoClicks>
          </Linear>
        </Creative>
      </Creatives>
    </InLine>
  </Ad>
</VAST>`;
    expect(extractPornhubClickUrl(vast)).toBe(
      "https://www.pornhub.com/_xa/deep_click?h=8339&url=https%253A%252F%252Fexample.com%252Fin%252F%253Ftrack%253DPH&vf=43a2"
    );
  });

  it("extracts ClickThrough URL from VAST XML without CDATA", () => {
    const vast = `<VideoClicks><ClickThrough>https://www.pornhub.com/_xa/deep_click?h=1&amp;url=https%3A%2F%2Fexample.com%2F</ClickThrough></VideoClicks>`;
    expect(extractPornhubClickUrl(vast)).toBe(
      "https://www.pornhub.com/_xa/deep_click?h=1&url=https%3A%2F%2Fexample.com%2F"
    );
  });

  it("returns null for third-party iframe creatives and empty inputs", () => {
    const iframeHtml = `<HTML><BODY><iframe src="https://a.adtng.com/get/10008697" click_url="https://www.pornhub.com/_xa/deep_click?url=&vf=123"></iframe></BODY></HTML>`;
    expect(extractPornhubClickUrl(iframeHtml)).toBeNull();
    expect(extractPornhubClickUrl("")).toBeNull();
  });
});

describe("canonicalizePornhubAdUrl", () => {
  it("unwraps single-encoded destination URLs and strips vf", () => {
    const clickUrl =
      "https://www.pornhub.com/_xa/deep_click?h=abc&url=https%3A%2F%2Fs.optvz.com%2Fclick.php%3Fd%3Dxyz%26vf%3Ddropme&vf=outer";
    expect(canonicalizePornhubAdUrl(clickUrl)).toBe(
      "https://s.optvz.com/click.php?d=xyz"
    );
  });

  it("unwraps double-encoded destination URLs (e.g. Binom trackers)", () => {
    const clickUrl =
      "https://www.pornhub.com/_xa/deep_click?h=abc&url=https%253A%252F%252Ftj-tracker.store%252Fc3kgl1k.php%253Fkey%253D5ffd9d3b%2526Site%253DPornhub&vf=outer";
    expect(canonicalizePornhubAdUrl(clickUrl)).toBe(
      "https://tj-tracker.store/c3kgl1k.php?key=5ffd9d3b&Site=Pornhub"
    );
  });

  it("returns null when url param is missing, empty, or non-http", () => {
    expect(
      canonicalizePornhubAdUrl(
        "https://www.pornhub.com/_xa/deep_click?h=abc&url=&vf=123"
      )
    ).toBeNull();
    expect(
      canonicalizePornhubAdUrl(
        "https://www.pornhub.com/_xa/deep_click?h=abc&url=javascript%3Aalert(1)"
      )
    ).toBeNull();
    expect(canonicalizePornhubAdUrl("not a url")).toBeNull();
  });
});
