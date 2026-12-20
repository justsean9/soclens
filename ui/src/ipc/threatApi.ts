import type {
  RfCapabilitiesReport,
  RfCtiQueryRequest,
  RfCtiQueryResult,
} from "../views/threat/threatTypes";
import { isLiveTauriRuntime, soclensApi } from "./client";
import { devPreviewThreat } from "./devPreviewThreat";

export type ThreatQueryRequest = RfCtiQueryRequest & { tenantId?: string };

/**
 * Injectable backend adapter for the Threat (Recorded Future) workbench.
 * Defaults to live Tauri IPC inside the desktop app and deterministic offline
 * preview fixtures outside Tauri (dev preview & unit tests).
 */
export interface ThreatBackendAdapter {
  probeCapabilities(): Promise<RfCapabilitiesReport>;
  queryCtiModule(request: ThreatQueryRequest): Promise<RfCtiQueryResult>;
}

export const tauriThreatAdapter: ThreatBackendAdapter = {
  probeCapabilities: () => soclensApi.probeRfCapabilities(),
  queryCtiModule: (request) =>
    soclensApi.queryRfCti({
      module: request.module,
      query: request.query,
      limit: request.limit,
      tenantId: request.tenantId,
    }),
};

let customAdapter: ThreatBackendAdapter | null = null;

function resolveActiveAdapter(): ThreatBackendAdapter {
  if (customAdapter) return customAdapter;
  return isLiveTauriRuntime() ? tauriThreatAdapter : devPreviewThreat;
}

export function configureThreatAdapter(adapter: ThreatBackendAdapter): void {
  customAdapter = adapter;
}

export function resetThreatAdapter(): void {
  customAdapter = null;
}

export function getThreatAdapter(): ThreatBackendAdapter {
  return resolveActiveAdapter();
}

export const threatApi: ThreatBackendAdapter = {
  probeCapabilities: () => resolveActiveAdapter().probeCapabilities(),
  queryCtiModule: (request) => resolveActiveAdapter().queryCtiModule(request),
};
