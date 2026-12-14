import { ipcInvoke } from "./client";

export type SavedCommandScope = "personal" | "shared";

export type SavedCommandCategory =
  | "hunt"
  | "triage"
  | "detection"
  | "osint"
  | "reporting"
  | "custom";

export interface SavedCommand {
  id: string;
  workspace_id: string;
  title: string;
  description: string;
  prompt_template: string;
  category: SavedCommandCategory | string;
  scope: SavedCommandScope;
  owner: string;
  default_persona_id?: string | null;
  default_lookback?: string | null;
  is_builtin: boolean;
  use_count: number;
  sort_order: number;
  created_at: string;
  updated_at: string;
}

export interface SaveSavedCommandInput {
  id?: string | null;
  title: string;
  description?: string;
  prompt_template: string;
  category: SavedCommandCategory | string;
  scope: SavedCommandScope;
  default_persona_id?: string | null;
  default_lookback?: string | null;
  sort_order?: number | null;
}

export function listSavedCommands(): Promise<SavedCommand[]> {
  return ipcInvoke<SavedCommand[]>("list_saved_commands");
}

export function saveSavedCommand(input: SaveSavedCommandInput): Promise<SavedCommand> {
  return ipcInvoke<SavedCommand>("save_saved_command", { input });
}

export function deleteSavedCommand(commandId: string): Promise<void> {
  return ipcInvoke<void>("delete_saved_command", { commandId });
}

export function recordSavedCommandUse(commandId: string): Promise<void> {
  return ipcInvoke<void>("record_saved_command_use", { commandId });
}

export const savedCommandsApi = {
  listSavedCommands,
  saveSavedCommand,
  deleteSavedCommand,
  recordSavedCommandUse,
};
