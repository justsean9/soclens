export type StaticContextKind =
  | "asset_identity"
  | "authorized_tool"
  | "network_zone"
  | "escalation_contact"
  | "environment_runbook";

export interface StaticContextEntry {
  id: string;
  tenant_id: string;
  kind: StaticContextKind;
  key: string;
  aliases: string[];
  title: string;
  body: string;
  priority: string;
  bunit: string;
  owner: string;
  category_tags: string[];
  expected_ips: string[];
  expected_processes: string[];
  predicates: string[];
  source: string;
  created_at: string;
  updated_at: string;
}

export interface StaticContextImportReport {
  imported: number;
  skipped: number;
  skipped_reasons: string[];
}

export type EntitySuggestionKind =
  | "unmapped_entity"
  | "ip_host_drift"
  | "unexpected_process"
  | "alias_merge_candidate";

export type EntitySuggestionStatus = "open" | "accepted" | "dismissed";

export interface EntityMappingSuggestion {
  suggestion_id: string;
  tenant_id: string;
  entity_id: string;
  entity_type: string;
  entity_name: string;
  kind: EntitySuggestionKind;
  severity: string;
  title: string;
  reason: string;
  observed_value: string;
  expected_value: string;
  recommended_static_kind: StaticContextKind;
  recommended_action: string;
  status: EntitySuggestionStatus;
  created_at: string;
  updated_at: string;
}
