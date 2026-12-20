import { useCallback, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { soclensApi } from "../../ipc/client";
import type { SettingsSectionId } from "../../lib/navigation";
import { maskOptimisticPrompt } from "../../lib/promptRedaction";
import { updateEphemeralUiState } from "../../lib/workspaceUiState";
import type { ViewId } from "../../types";
import type { SettingsOverlayOrigin } from "./SettingsOverlayDialog";
import { isToastStoreLocked, pushToast, type ToastTone } from "./toastStore";
import { isPrivateOrReservedTarget } from "./tools/offlineDecoders";
import { openToolPill } from "./tools/toolDockStore";

export function isErrorBannerMessage(msg: string): boolean {
  return /^(failed|error|could not|invalid|cannot)\b/i.test(msg.trim()) || /\b(failed|error):/i.test(msg);
}

function inferToastTone(message: string): ToastTone {
  const trimmed = message.trim();
  if (isErrorBannerMessage(trimmed)) return "error";
  if (/\b(blocked|warning|denied|rate limit)\b/i.test(trimmed)) return "warning";
  if (/^(saved|synced|enabled|disabled|loaded|updated|added|cleared|approved|cleaned|sent)\b/i.test(trimmed)) {
    return "success";
  }
  return "info";
}

export interface UseAdalineShellStateOpts {
  isAdminRef: React.RefObject<boolean>;
  setActiveView: (v: ViewId) => void;
  setPreviousNonSettingsView: (v: ViewId) => void;
  setSettingsSection: (sec: SettingsSectionId | undefined) => void;
  setActiveSettingsSection: (sec: SettingsSectionId) => void;
  setSettingsIntegrationId: (id: string | null) => void;
  setNavRevision: Dispatch<SetStateAction<number>>;
  setStatusBannerRaw: Dispatch<SetStateAction<string>>;
}

function adjustOutsideRedactedToken(text: string, idx: number): number {
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf("[REDACTED", pos);
    if (start === -1 || start >= idx) break;
    const endIdx = text.indexOf("]", start + 9);
    if (endIdx === -1) break;
    const end = endIdx + 1;
    if (idx > start && idx < end) {
      return start >= 12 ? start : end;
    }
    pos = end;
  }
  return idx;
}

function splitToastContent(safeMsg: string): { title: string; message?: string } {
  if (safeMsg.length <= 160) return { title: safeMsg };
  const colonIdx = safeMsg.indexOf(": ");
  const dotIdx = safeMsg.indexOf(" · ");
  let splitIdx = -1;
  let sepLen = 0;
  if (colonIdx >= 12 && colonIdx <= 140) {
    splitIdx = colonIdx;
    sepLen = 2;
  } else if (dotIdx >= 12 && dotIdx <= 140) {
    splitIdx = dotIdx;
    sepLen = 3;
  } else {
    const wsIdx = safeMsg.lastIndexOf(" ", 120);
    if (wsIdx >= 12) {
      splitIdx = wsIdx;
      sepLen = 1;
    } else {
      splitIdx = 120;
      sepLen = 0;
    }
  }
  const adjusted = adjustOutsideRedactedToken(safeMsg, splitIdx);
  if (adjusted !== splitIdx) {
    splitIdx = adjusted;
    sepLen = 0;
  }
  const title = safeMsg.slice(0, splitIdx).trim();
  const message = safeMsg.slice(splitIdx + sepLen).trim();
  return message ? { title, message } : { title: safeMsg };
}

/**
 * Manages Adaline floating shell overlay state, redacted toast forwarding,
 * Sigma Studio handoffs into Knowledge, and fail-closed Tool Dock OSINT lookups.
 */
export function useAdalineShellState({
  isAdminRef,
  setActiveView,
  setPreviousNonSettingsView,
  setSettingsSection,
  setActiveSettingsSection,
  setSettingsIntegrationId,
  setNavRevision,
  setStatusBannerRaw,
}: UseAdalineShellStateOpts) {
  const [settingsOverlayOpen, setSettingsOverlayOpen] = useState(false);
  const [settingsOverlayOrigin, setSettingsOverlayOrigin] = useState<SettingsOverlayOrigin>("center");
  const [sigmaStudioSheetOpen, setSigmaStudioSheetOpen] = useState(false);
  const [sigmaStudioSourceLabel, setSigmaStudioSourceLabel] = useState<string>("");
  const [huntTenantId, setHuntTenantId] = useState("");
  const lastStatusRef = useRef("");
  const lastPushRef = useRef<{ msg: string; at: number }>({ msg: "", at: 0 });

  const setStatusBanner: Dispatch<SetStateAction<string>> = useCallback(
    (action) => {
      const msg = typeof action === "function" ? action(lastStatusRef.current) : action;
      if (msg === "") {
        lastStatusRef.current = "";
        lastPushRef.current = { msg: "", at: 0 };
        setStatusBannerRaw("");
        return;
      }
      if (isToastStoreLocked()) {
        return;
      }
      // Redact BEFORE updating refs, React state, or splitting across toast title/message.
      const safeMsg = maskOptimisticPrompt(msg);
      lastStatusRef.current = safeMsg;
      setStatusBannerRaw(safeMsg);
      const trimmed = safeMsg.trim();
      if (!trimmed) {
        lastPushRef.current = { msg: "", at: 0 };
        return;
      }
      const now = Date.now();
      if (safeMsg === lastPushRef.current.msg && now - lastPushRef.current.at < 500) {
        return;
      }
      lastPushRef.current = { msg: safeMsg, at: now };
      const tone = inferToastTone(safeMsg);
      const { title, message } = splitToastContent(trimmed);
      pushToast({
        tone,
        title,
        message,
        source: "shell",
        durationMs: tone === "error" ? 9000 : undefined,
      });
    },
    [setStatusBannerRaw],
  );

  const openSettingsOverlay = useCallback(
    (
      section?: SettingsSectionId,
      integrationId?: string | null,
      origin: SettingsOverlayOrigin = "center",
    ) => {
      setSettingsOverlayOrigin(origin);
      const isAdmin = isAdminRef.current;
      const safeSection =
        section && !isAdmin && ["integrations", "ai_policy", "network", "secret_manager", "role_access", "admin_locks", "branding", "personas", "diagnostics"].includes(section)
          ? "profile"
          : section;
      if (safeSection !== undefined || integrationId !== undefined) {
        setSettingsSection(safeSection);
        if (safeSection) setActiveSettingsSection(safeSection);
        setSettingsIntegrationId(isAdmin ? (integrationId ?? null) : null);
        setNavRevision((v) => v + 1);
      } else {
        setSettingsSection(undefined);
        setSettingsIntegrationId(null);
      }
      setSettingsOverlayOpen(true);
    },
    [isAdminRef, setActiveSettingsSection, setNavRevision, setSettingsIntegrationId, setSettingsSection],
  );

  const closeSettingsOverlay = useCallback(() => {
    setSettingsOverlayOpen(false);
  }, []);

  const openSigmaStudio = useCallback(
    (yamlOrRule?: string, title?: string) => {
      if (yamlOrRule && yamlOrRule.trim()) {
        updateEphemeralUiState({ sigmaYaml: yamlOrRule });
      }
      setSigmaStudioSourceLabel(title?.trim() || "Sigma Studio");
      setPreviousNonSettingsView("knowledge");
      setActiveView("knowledge");
      setSigmaStudioSheetOpen(true);
      setStatusBanner(
        title ? `Opened ${title} in Knowledge → Sigma Studio.` : "Opened Sigma Studio in Knowledge.",
      );
    },
    [setActiveView, setPreviousNonSettingsView, setStatusBanner],
  );

  const closeSigmaStudio = useCallback(() => {
    setSigmaStudioSheetOpen(false);
  }, []);

  const handlePivotToOsint = useCallback(
    (indicator: string) => {
      const clean = indicator.trim();
      if (!clean) {
        setPreviousNonSettingsView("threat");
        setActiveView("threat");
        return;
      }
      openToolPill({
        kind: "osint",
        title: `Inspect ${clean.slice(0, 24)}`,
        input: clean,
      });
    },
    [setActiveView, setPreviousNonSettingsView],
  );

  const handleToolDockOsintLookup = useCallback(async (indicator: string): Promise<string> => {
    const clean = indicator.trim();
    if (!clean || isPrivateOrReservedTarget(clean)) {
      throw new Error("Blocked: private, loopback, link-local, or reserved targets cannot be sent to external OSINT feeds.");
    }
    const bundle = await soclensApi.lookupIocIntel(clean);
    const hits = Array.isArray(bundle?.feeds) ? bundle.feeds : [];
    if (hits.length === 0) return `${clean}: no external OSINT hits returned.`;
    return hits
      .slice(0, 6)
      .map((f) => `${f.display_name || f.feed}: ${f.verdict || f.status}${f.summary ? ` — ${f.summary}` : ""}`)
      .join("\n");
  }, []);

  return {
    settingsOverlayOpen,
    settingsOverlayOrigin,
    openSettingsOverlay,
    closeSettingsOverlay,
    sigmaStudioSheetOpen,
    sigmaStudioSourceLabel,
    openSigmaStudio,
    closeSigmaStudio,
    huntTenantId,
    setHuntTenantId,
    setStatusBanner,
    handlePivotToOsint,
    handleToolDockOsintLookup,
  };
}
