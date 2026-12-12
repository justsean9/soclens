import type {
  AlertQueueItem,
  DiscoveredTenant,
  EntityMapRebuildReport,
  EntityMappingSuggestion,
  EntityNeighborhood,
  ForensicAuditLog,
  KnowledgeConsolidationReport,
  SocEntity,
  SocEntityEdge,
  SocLearningEntry,
  StaticContextEntry,
} from "../types";

export interface PreviewSeedData {
  queue_items?: AlertQueueItem[];
  knowledge?: SocLearningEntry[];
  entities?: SocEntity[];
  edges?: SocEntityEdge[];
  audit_logs?: ForensicAuditLog[];
  discovered_tenants?: DiscoveredTenant[];
  static_entries?: StaticContextEntry[];
  entity_suggestions?: EntityMappingSuggestion[];
}

export function readWindowPreviewSeed(): PreviewSeedData | null {
  if (typeof window === "undefined") return null;
  const w = window as unknown as { __SOCLENS_PREVIEW_SEED__?: PreviewSeedData };
  return w.__SOCLENS_PREVIEW_SEED__ ?? null;
}

export function buildDefaultPreviewEntities(now: string): {
  entities: SocEntity[];
  edges: SocEntityEdge[];
} {
  const entities: SocEntity[] = [
    {
      entity_id: "ent_host_acme_bak01",
      entity_type: "host",
      canonical_name: "srv-bak-01.acme.example",
      display_name: "srv-bak-01.acme.example",
      tenant_id: "acme-corp",
      aliases: ["srv-bak-01"],
      attributes: {},
      source: "splunk_es",
      confidence: 0.95,
      sighting_count: 4,
      risk_level: "low",
      priority: "high",
      category_tags: ["backup_server"],
      bunit: "IT-Infrastructure",
      owner: "secops-backup@acme.example",
      mapping_status: "drifted",
      source_platforms: ["splunk_es"],
      first_seen_at: now,
      last_seen_at: now,
    },
    {
      entity_id: "ent_host_wkstn_04",
      entity_type: "host",
      canonical_name: "wkstn-fin-04.acme.example",
      display_name: "wkstn-fin-04.acme.example",
      tenant_id: "acme-corp",
      aliases: ["wkstn-fin-04"],
      attributes: {},
      source: "splunk_es",
      confidence: 0.88,
      sighting_count: 2,
      risk_level: "medium",
      priority: "medium",
      category_tags: [],
      bunit: "",
      owner: "",
      mapping_status: "unmapped",
      source_platforms: ["splunk_es"],
      first_seen_at: now,
      last_seen_at: now,
    },
    {
      entity_id: "ent_ip_acme_scanner",
      entity_type: "ip",
      canonical_name: "10.85.15.88",
      display_name: "10.85.15.88",
      tenant_id: "acme-corp",
      aliases: [],
      attributes: {},
      source: "splunk_es",
      confidence: 0.95,
      sighting_count: 6,
      risk_level: "low",
      priority: "high",
      category_tags: ["backup_server"],
      bunit: "IT-Infrastructure",
      owner: "secops-backup@acme.example",
      mapping_status: "verified",
      source_platforms: ["splunk_es"],
      first_seen_at: now,
      last_seen_at: now,
    },
    {
      entity_id: "ent_proc_sccm",
      entity_type: "process",
      canonical_name: "CcmExec.exe",
      display_name: "CcmExec.exe",
      tenant_id: "acme-corp",
      aliases: [],
      attributes: {},
      source: "splunk_es",
      confidence: 0.9,
      sighting_count: 3,
      risk_level: "low",
      priority: "medium",
      category_tags: ["authorized_agent"],
      bunit: "IT-Ops",
      owner: "endpoint-eng@acme.example",
      mapping_status: "verified",
      source_platforms: ["splunk_es"],
      first_seen_at: now,
      last_seen_at: now,
    },
  ];
  const edges: SocEntityEdge[] = [
    {
      edge_id: "edge_acme_1",
      src_entity_id: "ent_host_acme_bak01",
      rel_type: "runs_process",
      dst_entity_id: "ent_proc_sccm",
      tenant_id: "acme-corp",
      source: "splunk_es",
      evidence_summary: "Observed during SCCM inventory window",
      confidence: 0.9,
      observation_count: 3,
      first_seen_at: now,
      last_seen_at: now,
    },
    {
      edge_id: "edge_acme_2",
      src_entity_id: "ent_host_acme_bak01",
      rel_type: "uses_ip",
      dst_entity_id: "ent_ip_acme_scanner",
      tenant_id: "acme-corp",
      source: "splunk_es",
      evidence_summary: "Authorized internal scanner IP",
      confidence: 0.95,
      observation_count: 4,
      first_seen_at: now,
      last_seen_at: now,
    },
  ];
  return { entities, edges };
}

function isPreviewNoise(entry: SocLearningEntry): boolean {
  const txt = entry.lesson.trim().toLowerCase();
  const title = entry.title.trim().toLowerCase();
  if (!txt || txt.length < 12) return true;
  if (["hello", "test", "hi", "hey", "asfafafaf"].includes(txt)) return true;
  if (title.startsWith("chat: /help") || title.startsWith("chat: /ioc") || title.startsWith("chat: /spl")) {
    return true;
  }
  return title.includes("unmapped grouping fields");
}

export function buildEntityPreviewHandlers(deps: {
  knowledge: SocLearningEntry[];
  queueItems: AlertQueueItem[];
  entities: SocEntity[];
  edges: SocEntityEdge[];
  staticEntries?: StaticContextEntry[];
  suggestions?: EntityMappingSuggestion[];
  emitSyncEvent: (ev: string, data?: Record<string, unknown>) => void;
}) {
  const { knowledge, queueItems, entities, edges, staticEntries = [], suggestions = [], emitSyncEvent } = deps;

  return {
    list_knowledge_entities: (a: Record<string, unknown>) => {
      const hasTid = typeof a.tenantId === "string";
      const tid = hasTid ? (a.tenantId as string).trim().toLowerCase() : null;
      const kind = typeof a.kind === "string" ? a.kind.trim().toLowerCase() : "";
      const q = typeof a.query === "string" ? a.query.trim().toLowerCase() : "";
      const limit = typeof a.limit === "number" ? a.limit : 150;
      return entities
        .filter((e) => {
          if (tid === null || tid === "all") return true;
          if (tid === "") return e.tenant_id.toLowerCase() === "global";
          return e.tenant_id.toLowerCase() === tid || e.tenant_id.toLowerCase() === "global";
        })
        .filter((e) => !kind || e.entity_type.toLowerCase() === kind)
        .filter(
          (e) =>
            !q ||
            e.canonical_name.toLowerCase().includes(q) ||
            e.display_name.toLowerCase().includes(q) ||
            e.aliases.some((al) => al.toLowerCase().includes(q)),
        )
        .slice(0, limit);
    },
    list_knowledge_edges: (a: Record<string, unknown>) => {
      const hasTid = typeof a.tenantId === "string";
      const tid = hasTid ? (a.tenantId as string).trim().toLowerCase() : null;
      const limit = typeof a.limit === "number" ? a.limit : 250;
      return edges
        .filter((ed) => {
          if (tid === null || tid === "all") return true;
          if (tid === "") return ed.tenant_id.toLowerCase() === "global";
          return ed.tenant_id.toLowerCase() === tid || ed.tenant_id.toLowerCase() === "global";
        })
        .slice(0, limit);
    },
    get_entity_neighborhood: (a: Record<string, unknown>): EntityNeighborhood | null => {
      const eid = String(a.entityId ?? "");
      const reqTid = typeof a.tenantId === "string" ? a.tenantId.trim().toLowerCase() : null;
      const entity = entities.find((e) => e.entity_id === eid);
      if (!entity) return null;
      if (
        reqTid !== null &&
        reqTid !== "all" &&
        entity.tenant_id.toLowerCase() !== reqTid &&
        entity.tenant_id.toLowerCase() !== "global"
      ) {
        return null;
      }
      const effScope = reqTid !== null && reqTid !== "all" ? reqTid : entity.tenant_id.toLowerCase();
      const relEdges = edges.filter(
        (ed) =>
          (ed.src_entity_id === eid || ed.dst_entity_id === eid) &&
          (ed.tenant_id.toLowerCase() === effScope || ed.tenant_id.toLowerCase() === "global"),
      );
      const neighborIds = new Set<string>();
      for (const ed of relEdges) {
        if (ed.src_entity_id !== eid) neighborIds.add(ed.src_entity_id);
        if (ed.dst_entity_id !== eid) neighborIds.add(ed.dst_entity_id);
      }
      const neighbors = entities.filter(
        (e) =>
          neighborIds.has(e.entity_id) &&
          (e.tenant_id.toLowerCase() === effScope || e.tenant_id.toLowerCase() === "global"),
      );
      const needle = entity.canonical_name.toLowerCase();
      const linked_learnings = knowledge.filter(
        (k) =>
          k.status.toLowerCase() === "approved" &&
          (k.tenant_id.toLowerCase() === effScope || k.tenant_id.toLowerCase() === "global") &&
          ((k.linked_entities ?? []).some((x) => x.toLowerCase() === needle) ||
            k.title.toLowerCase().includes(needle) ||
            k.lesson.toLowerCase().includes(needle)),
      );
      const linked_alerts = queueItems
        .filter((al) => {
          const alTid = al.tenant_id.trim().toLowerCase();
          const tenantOk =
            effScope === "global" || effScope === ""
              ? alTid === "global" || alTid === ""
              : alTid === effScope || alTid === "global" || alTid === "";
          return (
            tenantOk &&
            (al.entities.some((x) => x.toLowerCase().includes(needle)) ||
              al.title.toLowerCase().includes(needle) ||
              al.summary.toLowerCase().includes(needle))
          );
        })
        .slice(0, 20)
        .map((al) => ({
          id: al.id,
          title: al.title,
          source: al.source,
          severity: al.severity,
          status: al.status,
          disposition: al.disposition,
          occurred_at: al.occurred_at,
        }));
      const linked_static_context = staticEntries.filter(
        (s) =>
          (s.tenant_id.toLowerCase() === effScope || s.tenant_id.toLowerCase() === "global") &&
          (s.key.toLowerCase() === needle ||
            s.aliases.some((al) => al.toLowerCase() === needle) ||
            s.expected_ips.some((ip) => ip.toLowerCase() === needle) ||
            s.expected_processes.some((pr) => pr.toLowerCase() === needle)),
      );
      const open_suggestions = suggestions.filter(
        (sg) =>
          sg.status === "open" &&
          sg.tenant_id.toLowerCase() === entity.tenant_id.toLowerCase() &&
          (sg.entity_id === entity.entity_id || sg.entity_name.toLowerCase() === needle),
      );
      return {
        entity,
        edges: relEdges,
        neighbors,
        linked_learnings,
        linked_alerts,
        linked_static_context,
        open_suggestions,
      };
    },
    rebuild_knowledge_entity_map: (): EntityMapRebuildReport => {
      emitSyncEvent("knowledge_updated");
      return {
        alerts_scanned: queueItems.length,
        learnings_scanned: knowledge.length,
        entities_upserted: entities.length,
        edges_upserted: edges.length,
      };
    },
    delete_knowledge_entry: (a: Record<string, unknown>) => {
      const id = String(a.id ?? "");
      const idx = knowledge.findIndex((k) => k.id === id);
      if (idx >= 0) knowledge.splice(idx, 1);
      emitSyncEvent("knowledge_updated");
      return null;
    },
    consolidate_knowledge_base: (): KnowledgeConsolidationReport => {
      let noise_pruned = 0;
      let duplicates_merged = 0;
      const seen = new Map<string, SocLearningEntry>();
      for (let i = knowledge.length - 1; i >= 0; i--) {
        const entry = knowledge[i];
        if (isPreviewNoise(entry)) {
          knowledge.splice(i, 1);
          noise_pruned++;
          continue;
        }
        const fp = entry.fingerprint || `${entry.tenant_id}|${entry.category}|${entry.lesson.trim().toLowerCase()}`;
        const existing = seen.get(fp);
        if (existing) {
          existing.seen_count = (existing.seen_count ?? 1) + (entry.seen_count ?? 1);
          knowledge.splice(i, 1);
          duplicates_merged++;
        } else {
          seen.set(fp, entry);
        }
      }
      emitSyncEvent("knowledge_updated");
      return { noise_pruned, duplicates_merged, remaining_entries: knowledge.length };
    },
  };
}
