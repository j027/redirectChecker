import { Browser } from "patchright";
import { setTimeout as setTimeoutPromise } from "timers/promises";
import { hunterService } from "./hunterService.js";
import { aiClassifierService } from "./aiClassifierService.js";
import { parseProxy, spoofWindowsChrome } from "../utils/playwrightUtilities.js";
import pool from "../dbPool.js";
import crypto from "crypto";
import { sendAlert, sendCloakerAddedAlert } from "./alertService.js";
import { BrowserManagerService } from "./browserManagerService.js";
import { reportSite } from "./reportService.js";
import { DetectedSignals, createEmptySignals } from "./signalService.js";
import { decideScam } from "./scamDecision.js";
import { logHunterEvent } from "./hunterEventLogger.js";

export class PornhubAdHunter {
  private browser: Browser | null = null;
  private browserInitializing: boolean = false;

  async init(): Promise<void> {
    await this.ensureBrowserIsHealthy();
  }

  async restartBrowser(): Promise<void> {
    console.log("Restarting PornhubAdHunter browser...");
    try {
      this.browserInitializing = true;
      this.browser = await BrowserManagerService.forceRestartBrowser(this.browser, false);
    } finally {
      this.browserInitializing = false;
    }
  }

  private async ensureBrowserIsHealthy(): Promise<void> {
    await BrowserManagerService.ensureBrowserHealth(
      this.browser,
      this.browserInitializing,
      async () => {
        try {
          this.browserInitializing = true;
          await BrowserManagerService.closeBrowser(this.browser);
          this.browser = await BrowserManagerService.createBrowser(false);
          console.log("PornhubAdHunter initialized new browser");
        } finally {
          this.browserInitializing = false;
        }
      }
    );
  }

  async close(): Promise<void> {
    await BrowserManagerService.closeBrowser(this.browser);
    this.browser = null;
  }

  async cancel(): Promise<void> {
    console.warn("Cancelling PornhubAdHunter browser...");
    await BrowserManagerService.cancelBrowser(this.browser, "PornhubAdHunter");
    this.browser = null;
  }

  async huntPornhubAds(): Promise<boolean> {
    return this.huntPornhubAdsInternal();
  }

  private async huntPornhubAdsInternal(): Promise<boolean> {
    await this.ensureBrowserIsHealthy();

    if (this.browser == null || !this.browser.isConnected()) {
      console.error(
        "Browser has not been initialized or crashed - pornhub ad hunter failed"
      );
      await logHunterEvent("pornhub", "error", "Browser not initialized or crashed");
      return false;
    }

    // Get the pornhub ad URL
    let adUrl: string | null = null;

    // try to grab a url up to 10 times, giving up if no url found
    for (let i = 0; i < 10; i++) {
      adUrl = await this.getPornhubAdUrl();
      if (adUrl != null) {
        break;
      }
      await setTimeoutPromise(2000);
    }

    if (adUrl == null) {
      console.log("Failed to get pornhub ad url, giving up");
      await logHunterEvent("pornhub", "error", "Failed to get pornhub ad URL after 10 attempts");
      return false;
    }

    const adDestination = this.canonicalizePornhubAdUrl(adUrl);
    if (adDestination == null) {
      console.log("Failed to canonicalize pornhub ad");
      return false;
    }

    console.log("Got a pornhub ad URL:", adDestination);
    await logHunterEvent("pornhub", "cycle_start", `Processing pornhub ad`, { url: adDestination });

    // Process the ad (similar to handleSearchAd)
    await this.handlePornhubAd(adDestination);

    return true;
  }

  private async handlePornhubAd(adDestination: string) {
    // Check if this is already a known scam
    const isKnownScam = await this.checkIfPornhubAdIsKnownScam(adDestination);
    if (isKnownScam) {
      await logHunterEvent("pornhub", "ad_skipped", `Known scam, skipping`, { url: adDestination });
      return;
    }

    // Process the ad using the hunter service
    const processResult = await hunterService.processAd(
      adDestination,
      "https://www.pornhub.com/"
    );
    if (processResult == null) {
      console.log("Failed to process pornhub ad");
      await logHunterEvent("pornhub", "error", `Failed to process ad`, { url: adDestination });
      return;
    }

    const { screenshot, html, redirectionPath, signals } = processResult;
    const classifierResult = await aiClassifierService.runInference(screenshot);
    const finalUrl =
      redirectionPath[redirectionPath.length - 1] || adDestination;

    // Check if URL is whitelisted - skip processing if so
    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(`✅ Whitelisted domain detected: ${finalUrl} - Skipping pornhub ad processing`);
      await logHunterEvent("pornhub", "whitelisted", `Whitelisted: ${finalUrl}`, { url: adDestination, final_url: finalUrl });
      return;
    }

    try {
      const { isScam: rawIsScam, confidenceScore } = classifierResult;
      const decision = decideScam(rawIsScam, confidenceScore, signals);
      const isScam = decision.isScam;

      await logHunterEvent("pornhub", "classification", `Classified ${finalUrl}`, {
        url: adDestination,
        final_url: finalUrl,
        classifier_is_scam: rawIsScam,
        confidence: confidenceScore,
        has_signal: decision.hasSignal,
        has_strong_signals: decision.hasStrongSignals,
        active_signal_count: decision.activeSignalCount,
        decision_reason: decision.reason,
        effective_is_scam: isScam,
        redirect_hops: redirectionPath.length
      });

      // Save classifier data (use raw values for training)
      await aiClassifierService.saveData(
        finalUrl,
        screenshot,
        html,
        rawIsScam,
        confidenceScore,
        {
          sourceType: "pornhub",
          onnxEffectiveIsScam: isScam,
        }
      );

      // Get a client from the pool for transaction support
      const client = await pool.connect();

      try {
        // Start transaction
        await client.query("BEGIN");

        // Check if ad exists
        const existingAdId = await hunterService.findExistingSource(
          adDestination,
          "pornhub",
          client
        );

        if (existingAdId != null) {
          const existingAdQuery = await client.query(
            `SELECT id, is_scam FROM ads 
            WHERE id = $1 AND ad_type = 'pornhub'`,
            [existingAdId]
          );
          const existingAd = existingAdQuery.rows[0];

          // Update existing ad
          await client.query(
            `UPDATE ads SET 
               last_seen = CURRENT_TIMESTAMP,
               last_updated = CURRENT_TIMESTAMP,
               final_url = $1,
               redirect_path = $2,
               classifier_is_scam = $3,
               confidence_score = $4,
               signal_fullscreen = $5,
               signal_keyboard_lock = $6,
               signal_pointer_lock = $7,
               signal_third_party_hosting = $8,
               signal_ip_address = $9,
               signal_page_frozen = $10,
               signal_worker_bomb = $11
             WHERE id = $12`,
            [
              finalUrl,
              hunterService.pgArray(redirectionPath),
              rawIsScam,
              confidenceScore,
              signals.fullscreenRequested,
              signals.keyboardLockRequested,
              signals.pointerLockRequested,
              signals.isThirdPartyHosting,
              signals.isIpAddress,
              signals.pageLoadFrozen,
              signals.workerBombDetected,
              existingAd.id,
            ]
          );

          // Check if status changed
          if (existingAd.is_scam !== isScam) {
            await client.query(`UPDATE ads SET is_scam = $1 WHERE id = $2`, [
              isScam,
              existingAd.id,
            ]);

            // Add history record
            const reason = isScam
              ? `Changed to scam with confidence ${(confidenceScore * 100).toFixed(1)}%`
              : `No longer classified as scam (confidence: ${(confidenceScore * 100).toFixed(1)}%)`;

            await client.query(
              `INSERT INTO ad_status_history 
               (ad_id, previous_status, new_status, classifier_is_scam, confidence_score, reason)
               VALUES ($1, $2, $3, $4, $5, $6)`,
              [existingAd.id, existingAd.is_scam, isScam, rawIsScam, confidenceScore, reason]
            );

            console.log(
              `Pornhub ad status changed from ${existingAd.is_scam} to ${isScam}`
            );
            await logHunterEvent("pornhub", "status_changed", `Status changed from ${existingAd.is_scam} to ${isScam}`, {
              url: adDestination, final_url: finalUrl, confidence: confidenceScore
            });

            // Send alert if status changed to scam
            if (isScam) {
              await sendAlert({
                type: "pornhubAd",
                initialUrl: adDestination,
                finalUrl,
                isNew: false,
                confidenceScore,
                redirectionPath,
                cloakerCandidate: adDestination,
                decisionReason: decision.reason,
              });

              const { added: addedToRedirectChecker, strategy } = 
                await hunterService.tryAddToRedirectChecker(adDestination);
              if (addedToRedirectChecker) {
                await sendCloakerAddedAlert(adDestination, "Pornhub Ad", strategy);
              } else if (this.shouldForceReport(adDestination, finalUrl, redirectionPath)) {
                // Cloaking scam detected - force report even though redirect checker failed
                console.log(`⚠️ Cloaking scam detected - forcing direct report for: ${finalUrl}`);
                await reportSite(finalUrl, adDestination, screenshot, html, { signals, confidenceScore, adId: existingAd.id });
                await sendCloakerAddedAlert(finalUrl, "Pornhub Ad (Force Reported)");
              }
              console.log(
                `Auto-add to redirect checker for changed status: ${addedToRedirectChecker ? "Success" : "Failed (possibly cloaking)"}`
              );
            }
          }

          console.log(`Updated existing pornhub ad: ${existingAd.id}`);
        } else {
          // Insert new ad
          const adId = crypto.randomUUID();

          await client.query(
            `INSERT INTO ads
             (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
              signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
            [
              adId,
              "pornhub",
              adDestination,
              finalUrl,
              hunterService.pgArray(redirectionPath),
              rawIsScam,
              confidenceScore,
              isScam,
              signals.fullscreenRequested,
              signals.keyboardLockRequested,
              signals.pointerLockRequested,
              signals.isThirdPartyHosting,
              signals.isIpAddress,
              signals.pageLoadFrozen,
              signals.workerBombDetected,
            ]
          );

          console.log(`Inserted new pornhub ad: ${adId}, is_scam: ${isScam}`);
          await logHunterEvent("pornhub", "ad_processed", `New pornhub ad: ${isScam ? "SCAM" : "clean"}`, {
            ad_id: adId, url: adDestination, final_url: finalUrl, is_scam: isScam, confidence: confidenceScore
          });

          // Send alert if new scam
          if (isScam) {
            await sendAlert({
              type: "pornhubAd",
              initialUrl: adDestination,
              finalUrl,
              isNew: true,
              confidenceScore,
              redirectionPath,
              cloakerCandidate: adDestination,
              decisionReason: decision.reason,
            });

            const { added: addedToRedirectChecker, strategy: newStrategy } = 
              await hunterService.tryAddToRedirectChecker(adDestination);
            if (addedToRedirectChecker) {
              await sendCloakerAddedAlert(adDestination, "Pornhub Ad", newStrategy);
            } else if (this.shouldForceReport(adDestination, finalUrl, redirectionPath)) {
              // Cloaking scam detected - force report even though redirect checker failed
              console.log(`⚠️ Cloaking scam detected - forcing direct report for: ${finalUrl}`);
              await reportSite(finalUrl, adDestination, screenshot, html, { signals, confidenceScore, adId });
              await sendCloakerAddedAlert(finalUrl, "Pornhub Ad (Force Reported)");
            }
            console.log(
              `Auto-add to redirect checker for new scam: ${addedToRedirectChecker ? "Success" : "Failed (possibly cloaking)"}`
            );
          }
        }

        // Commit transaction
        await client.query("COMMIT");
      } catch (error) {
        // Rollback on error
        await client.query("ROLLBACK");
        console.log(`Error while trying to update ad in the database ${error}`)
        await logHunterEvent("pornhub", "error", `Database error: ${error}`, { url: adDestination });
      } finally {
        // Always release the client back to the pool
        client.release();
      }
    } catch (dbError) {
      console.error(`Database error while processing pornhub ad: ${dbError}`);
      await logHunterEvent("pornhub", "error", `Database error: ${dbError}`, { url: adDestination });
    }
  }

  private async checkIfPornhubAdIsKnownScam(
    adDestination: string
  ): Promise<boolean> {
    const client = await pool.connect();
    try {
      const id = await hunterService.findExistingSource(adDestination, "pornhub", client);

      if (id == null){
        return false;
      }

      // Check if this URL is already known to be a scam
      const existingAdQuery = await client.query(
        `SELECT id, is_scam FROM ads 
       WHERE id = $1 AND ad_type = 'pornhub'`,
        [id]
      );

      const existingAd = existingAdQuery.rows[0];

      // If ad exists and is already marked as a scam, just update last_seen and return
      if (existingAd && existingAd.is_scam) {
        await client.query(
          `UPDATE ads SET last_seen = CURRENT_TIMESTAMP 
         WHERE id = $1`,
          [existingAd.id]
        );

        console.log(`Skipping already known scam pornhub ad: ${adDestination}`);
        return true;
      }
    } 
    catch(error) {
      console.log(`An error occured while checking for a known scam: ${error}`)
    }
    finally {
      client.release();
    }
    return false;
  }

  private async getPornhubAdUrl(): Promise<string | null> {
    if (this.browser == null) {
      console.error(
        "Browser has not been initialized - pornhub ad hunter failed"
      );
      return null;
    }

    const context = await this.browser.newContext({
      proxy: await parseProxy("hunter"),
      viewport: null,
    });

    const page = await context.newPage();

    try {
      // Make direct request to the ad API endpoint
      await spoofWindowsChrome(context, page);
      const response = await page.evaluate(async () => {
        const response = await fetch(
          "https://www.pornhub.com/_xa/ads_batch?data=%5B%7B%22spots%22%3A%5B%7B%22zone%22%3A30781%7D%5D%7D%5D"
        );
        return await response.json();
      });

      if (!response || !response[0] || !response[0].full_html) {
        console.log("Failed to get ad data or invalid response format");
        return null;
      }

      const adHtml = response[0].full_html;

      // Extract URL using regex
      const url = await page.evaluate((html) => {
        const regex = new RegExp('(?<=<a href=").+(?=" target)');
        const match = html.match(regex);
        return match ? match[0] : null;
      }, adHtml);

      if (!url) {
        console.log("Couldn't extract ad URL from HTML");
        return null;
      }

      return url;
    } catch (error) {
      console.error(`Error while fetching pornhub ads: ${error}`);
      return null;
    } finally {
      await page.close();
      await context.close();
    }
  }

  private canonicalizePornhubAdUrl(url: string): string | null {
    try {
      let adDestination = new URL(url).searchParams.get("url");
      if (adDestination == null) {
        return null;
      }

      // decode until the string stops changing
      let prevValue = "";
      let maxIterations = 5;

      for (let i = 0; i < maxIterations && adDestination !== prevValue; i++) {
        prevValue = adDestination;
        adDestination = decodeURIComponent(adDestination);
      }

      // remove unique url parameter that the actual redirect would strip anyways
      const adUrl = new URL(adDestination);
      adUrl.searchParams.delete("vf");

      return adUrl.toString();
    } catch (error) {
      console.log("Error while trying to canonicalize pornhub ad url", error);
      return null;
    }
  }

  /**
   * Determines if a scam should be force-reported even if redirect checker fails.
   * This handles cloaking scams that use fingerprinting to hide from automated detection.
   * 
   * Criteria for force reporting:
   * 1. Contains known scammer patterns (e.g., "ABR" path)
   * 2. Same-domain redirect (initial and final URL on same domain but different paths)
   * 3. Short redirect chain (2-3 hops, typical of self-redirecting cloakers)
   */
  private shouldForceReport(initialUrl: string, finalUrl: string, redirectionPath: string[]): boolean {
    try {
      const initialHostname = new URL(initialUrl).hostname;
      const finalHostname = new URL(finalUrl).hostname;
      const finalPath = new URL(finalUrl).pathname;
      
      // Check for known scammer patterns
      const knownCloakerPatterns = [
        '/ABR/',           // Known tech support scam pattern
        '/landers/',       // Common landing page pattern for scammers
        '/landing/',
        '/land/',
        'mp_adult'
      ];
      
      const hasKnownPattern = knownCloakerPatterns.some(pattern => 
        finalPath.includes(pattern) || initialUrl.includes(pattern)
      );
      
      // Same-domain redirect check
      const isSameDomainRedirect = initialHostname === finalHostname && initialUrl !== finalUrl;
      
      // Short redirect chain (typical of cloaking)
      const isShortChain = redirectionPath.length >= 2 && redirectionPath.length <= 4;
      
      // Force report if it matches cloaking criteria
      const shouldForce = (hasKnownPattern && isSameDomainRedirect) || 
                         (isSameDomainRedirect && isShortChain);
      
      if (shouldForce) {
        console.log(`🎯 Cloaking scam pattern detected:`);
        console.log(`   - Known pattern: ${hasKnownPattern}`);
        console.log(`   - Same domain redirect: ${isSameDomainRedirect}`);
        console.log(`   - Short chain (${redirectionPath.length} hops): ${isShortChain}`);
      }
      
      return shouldForce;
    } catch (error) {
      console.error(`Error in shouldForceReport: ${error}`);
      return false;
    }
  }
}
