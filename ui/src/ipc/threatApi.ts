import type {
  RfCapabilitiesReport,
  RfCtiQueryRequest,
  RfCtiQueryResult,
} from "../views/threat/threatTypes";
import { devPreviewThreat } from "./devPreviewThreat";

/**
 * Injectable backend adapter for the Threat (Recorded Future) workbench.
 * Defaults to deterministic offline preview fixtures; Wave B3 wires live Tauri IPC
 * via `configureThreatAdapter(...)` without modifying `ThreatView`.
 */
export interface ThreatBackendAdapter {
  probeCapabilities(): Promise<RfCapabilitiesReport>;
  queryCtiModule(request: RfCtiQueryRequest): Promise<RfCtiQueryResult>;
}

let activeAdapter: ThreatBackendAdapter = devPreviewThreat;

export function configureThreatAdapter(adapter: ThreatBackendAdapter): void {
  activeAdapter = adapter;
}

export function resetThreatAdapter(): void {
  activeAdapter = devPreviewThreat;
}

export function getThreatAdapter(): ThreatBackendAdapter {
  return activeAdapter;
}

export const threatApi: ThreatBackendAdapter = {
  probeCapabilities: () => activeAdapter.probeCapabilities(),
  queryCtiModule: (request) => activeAdapter.queryCtiModule(request),
};
