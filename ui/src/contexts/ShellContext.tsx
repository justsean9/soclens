import { createContext, useContext, type ReactNode } from "react";
import type { useDisplayPrefs } from "../hooks/useDisplayPrefs";
import type { NavigationTarget } from "../lib/navigation";
import type {
  ActiveRunInfo,
  AIPolicyConfig,
  AppPreferences,
  BootstrapState,
  ChatSkillDefinition,
  Persona,
  ToolDefinition,
  ViewId,
} from "../types";

export interface ShellContextValue {
  bootstrap: BootstrapState;
  isAdmin: boolean;
  activeView: ViewId;
  navLayout: "horizontal" | "vertical";
  verticalNavOpen: boolean;
  activeThemeId: string;
  themeControls: ReturnType<typeof useDisplayPrefs>["themeControls"];
  uiZoom: number;
  textScale: number;
  statusBanner: string;
  refreshingWorkspace: boolean;
  pendingKnowledgeCount: number;
  personas: Persona[];
  chatSkills: ChatSkillDefinition[];
  activeRuns: ActiveRunInfo[];
  availableTools: ToolDefinition[];
  setStatusBanner: (msg: string) => void;
  setActiveView: (view: ViewId) => void;
  handleNavigate: (target: NavigationTarget) => void;
  loadBootstrap: () => Promise<void>;
  applyBootstrap: (state: BootstrapState) => void;
  handleWorkspaceRefresh: () => Promise<void>;
  handleSelectTheme: (id: string) => Promise<void>;
  handleToggleNavOrientation: () => Promise<void>;
  handleChangeUiZoom: (zoom: number) => Promise<void>;
  handleChangeTextScale: (scale: number) => Promise<void>;
  handleResetDisplayScale: () => Promise<void>;
  handleSaveDesktopPrefs: (prefs: AppPreferences) => Promise<boolean>;
  handleUpdatePolicy: (policy: AIPolicyConfig) => Promise<void>;
  handleToggleChatVisibility: (
    key: "show_thinking" | "show_tools" | "show_matched_findings",
    val: boolean,
  ) => Promise<void>;
  refreshPersonas: () => Promise<void>;
  refreshActiveRuns: () => Promise<void>;
  loadPendingKnowledge: () => Promise<void>;
}

const ShellContext = createContext<ShellContextValue | null>(null);

export function ShellProvider({
  value,
  children,
}: {
  value: ShellContextValue;
  children: ReactNode;
}) {
  return <ShellContext value={value}>{children}</ShellContext>;
}

export function useShellContext(): ShellContextValue {
  const ctx = useContext(ShellContext);
  if (!ctx) {
    throw new Error("useShellContext must be used within ShellProvider");
  }
  return ctx;
}
