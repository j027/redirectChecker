import { WebRiskServiceClient } from "@google-cloud/web-risk";

let webRiskClient: WebRiskServiceClient | null = null;

export function getWebRiskClient(): WebRiskServiceClient | null {
  return webRiskClient;
}

export async function initializeGoogleWebRiskClient(): Promise<void> {
  try {
    webRiskClient = new WebRiskServiceClient();
    await webRiskClient.initialize();
  } catch (error) {
    console.error(
      `There was an error trying to initialize google web risk client ${error}`
    );
    webRiskClient = null;
  }
}
