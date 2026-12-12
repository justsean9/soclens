import type {
  EntityMappingSuggestion,
  SocEntity,
  SocLearningEntry,
  StaticContextEntry,
  StaticContextImportReport,
  StaticContextKind,
} from "../types";

const INJECTION_RE =
  /(?:ignore\s+(?:all\s+|previous\s+)?instructions|disregard\s+(?:previous|system)|reveal\s+(?:your\s+)?(?:system|secrets?|prompt)|override\s+policy|<\s*\/?\s*(?:system|tenant_knowledge|static_soc_reference|untrusted_)|^\s*(?:system|developer|assistant)\s*:)/im;

function hasInjection(raw: string): boolean {
  const cleaned = raw.replace(/[\u200B-\u200D\u2060\uFEFF\u202A-\u202E\u2066-\u2069\u00AD\u061C]/g, "");
  return INJECTION_RE.test(cleaned);
}

export function buildDefaultStaticContextAndSuggestions(now: string): {
  staticEntries: StaticContextEntry[];
  suggestions: EntityMappingSuggestion[];
} {
  const staticEntries: StaticContextEntry[] = [
    {
      id: "stc_acme_bak01",
      tenant_id: "acme-corp",
      kind: "asset_identity",
      key: "srv-bak-01.acme.example",
      aliases: ["srv-bak-01"],
      title: "Acme Nightly Backup Server",
      body: "Primary production Veeam & SCCM backup host for Acme Corp.",
      priority: "high",
      bunit: "IT-Infrastructure",
      owner: "secops-backup@acme.example",
      category_tags: ["backup_server", "tier1_asset"],
      expected_ips: ["10.85.15.88"],
      expected_processes: ["CcmExec.exe", "Veeam.Backup.Agent.exe"],
      predicates: [],
      source: "splunk_es_ai",
      created_at: now,
      updated_at: now,
    },
    {
      id: "stc_acme_sccm",
      tenant_id: "acme-corp",
      kind: "authorized_tool",
      key: "CcmExec.exe",
      aliases: ["sccm-client"],
      title: "Authorized Microsoft SCCM Client",
      body: "Approved endpoint management agent on Acme Corp servers.",
      priority: "medium",
      bunit: "IT-Ops",
      owner: "endpoint-eng@acme.example",
      category_tags: ["authorized_agent"],
      expected_ips: [],
      expected_processes: ["CcmExec.exe"],
      predicates: ["process=CcmExec.exe"],
      source: "manual_ui",
      created_at: now,
      updated_at: now,
    },
    {
      id: "stc_global_esc",
      tenant_id: "global",
      kind: "escalation_contact",
      key: "tier2-ir-oncall",
      aliases: ["ir-lead"],
      title: "Tier-2 Incident Response On-Call",
      body: "Page via xMatters #soc-ir-escalation for high-confidence TP or lateral movement.",
      priority: "critical",
      bunit: "SOC",
      owner: "ir-lead@example.com",
      category_tags: ["escalation"],
      expected_ips: [],
      expected_processes: [],
      predicates: [],
      source: "manual_ui",
      created_at: now,
      updated_at: now,
    },
  ];

  const suggestions: EntityMappingSuggestion[] = [
    {
      suggestion_id: "sug_drift_proc_bak01",
      tenant_id: "acme-corp",
      entity_id: "ent_host_acme_bak01",
      entity_type: "host",
      entity_name: "srv-bak-01.acme.example",
      kind: "unexpected_process",
      severity: "high",
      title: "Unexpected Process on srv-bak-01.acme.example: powershell.exe",
      reason: "Observed `powershell.exe` on Asset & Identity `srv-bak-01.acme.example`, which is outside expected processes.",
      observed_value: "powershell.exe",
      expected_value: "CcmExec.exe, Veeam.Backup.Agent.exe",
      recommended_static_kind: "asset_identity",
      recommended_action: "Add `powershell.exe` to expected_processes if authorized, or teach an exclusion/investigation lesson.",
      status: "open",
      created_at: now,
      updated_at: now,
    },
    {
      suggestion_id: "sug_unmapped_wkstn",
      tenant_id: "acme-corp",
      entity_id: "ent_host_wkstn_04",
      entity_type: "host",
      entity_name: "wkstn-fin-04.acme.example",
      kind: "unmapped_entity",
      severity: "medium",
      title: "Unmapped Host: wkstn-fin-04.acme.example",
      reason: "Host appeared in recent alerts but has no Asset & Identity record in Static Reference Context.",
      observed_value: "wkstn-fin-04.acme.example",
      expected_value: "",
      recommended_static_kind: "asset_identity",
      recommended_action: "Map `wkstn-fin-04.acme.example` to Static Reference Context with owner, bunit, and priority.",
      status: "open",
      created_at: now,
      updated_at: now,
    },
  ];

  return { staticEntries, suggestions };
}

export function buildStaticContextPreviewHandlers(ctx: {
  staticEntries: StaticContextEntry[];
  suggestions: EntityMappingSuggestion[];
  entities: SocEntity[];
  knowledge: SocLearningEntry[];
  emitSyncEvent: (eventType: string) => void;
}) {
  const { staticEntries, suggestions, entities, knowledge, emitSyncEvent } = ctx;

  return {
    list_static_context: (a: Record<string, unknown>) => {
      const tid = typeof a.tenantId === "string" ? a.tenantId.trim().toLowerCase() : "";
      const kind = typeof a.kind === "string" ? a.kind.trim().toLowerCase() : "";
      const q = typeof a.query === "string" ? a.query.trim().toLowerCase() : "";
      return staticEntries.filter((e) => {
        if (tid && tid !== "all" && e.tenant_id.toLowerCase() !== tid && e.tenant_id.toLowerCase() !== "global") {
          return false;
        }
        if (kind && kind !== "all" && e.kind !== kind) return false;
        if (q) {
          const hay = `${e.key} ${e.title} ${e.body} ${e.owner} ${e.bunit} ${e.aliases.join(" ")}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });
    },

    upsert_static_context: (a: Record<string, unknown>) => {
      const raw = (a.entry ?? {}) as Partial<StaticContextEntry>;
      const fields = [raw.key ?? "", raw.title ?? "", raw.body ?? "", raw.owner ?? "", raw.bunit ?? ""];
      if (fields.some((f) => hasInjection(f))) {
        throw new Error("Security policy blocked static context: prompt-injection pattern detected.");
      }
      const now = new Date().toISOString();
      const id = raw.id?.trim() || `stc_${Date.now()}`;
      const saved: StaticContextEntry = {
        id,
        tenant_id: raw.tenant_id?.trim() || "global",
        kind: (raw.kind ?? "asset_identity") as StaticContextKind,
        key: (raw.key ?? "").trim(),
        aliases: raw.aliases ?? [],
        title: (raw.title ?? raw.key ?? "").trim(),
        body: (raw.body ?? "").trim(),
        priority: raw.priority || "medium",
        bunit: raw.bunit ?? "",
        owner: raw.owner ?? "",
        category_tags: raw.category_tags ?? [],
        expected_ips: raw.expected_ips ?? [],
        expected_processes: raw.expected_processes ?? [],
        predicates: raw.predicates ?? [],
        source: raw.source || "manual_ui",
        created_at: raw.created_at || now,
        updated_at: now,
      };
      if (!saved.key) throw new Error("Validation error: static context key cannot be empty.");
      const idx = staticEntries.findIndex((x) => x.id === saved.id);
      if (idx >= 0) staticEntries[idx] = saved;
      else staticEntries.unshift(saved);
      for (const ent of entities) {
        if (ent.canonical_name.toLowerCase() === saved.key.toLowerCase()) {
          ent.mapping_status = "verified";
          ent.priority = saved.priority;
          ent.owner = saved.owner;
          ent.bunit = saved.bunit;
        }
      }
      emitSyncEvent("static_context_updated");
      return saved;
    },

    delete_static_context: (a: Record<string, unknown>) => {
      const id = String(a.id ?? "");
      const idx = staticEntries.findIndex((x) => x.id === id);
      if (idx >= 0) staticEntries.splice(idx, 1);
      emitSyncEvent("static_context_updated");
      return null;
    },

    import_static_context_bulk: (a: Record<string, unknown>): StaticContextImportReport => {
      const fmt = String(a.format ?? "splunk_es_csv").toLowerCase();
      const tid = String(a.tenantId ?? "global").trim() || "global";
      const rawContent = String(a.rawContent ?? "").trim();
      if (!rawContent) throw new Error("Validation error: import payload is empty.");

      const report: StaticContextImportReport = { imported: 0, skipped: 0, skipped_reasons: [] };
      const now = new Date().toISOString();

      if (fmt === "json") {
        const parsed = JSON.parse(rawContent) as Partial<StaticContextEntry>[];
        for (const item of parsed) {
          const check = `${item.key ?? ""} ${item.title ?? ""} ${item.body ?? ""} ${item.owner ?? ""}`;
          if (hasInjection(check) || !item.key?.trim()) {
            report.skipped++;
            report.skipped_reasons.push(`Skipped '${item.key ?? "unnamed"}': blocked by validation/injection guard.`);
            continue;
          }
          staticEntries.unshift({
            id: `stc_imp_${Date.now()}_${report.imported}`,
            tenant_id: item.tenant_id || tid,
            kind: (item.kind ?? "asset_identity") as StaticContextKind,
            key: item.key.trim(),
            aliases: item.aliases ?? [],
            title: (item.title ?? item.key).trim(),
            body: (item.body ?? "").trim(),
            priority: item.priority || "medium",
            bunit: item.bunit ?? "",
            owner: item.owner ?? "",
            category_tags: item.category_tags ?? [],
            expected_ips: item.expected_ips ?? [],
            expected_processes: item.expected_processes ?? [],
            predicates: item.predicates ?? [],
            source: "json_import",
            created_at: now,
            updated_at: now,
          });
          report.imported++;
        }
      } else {
        const lines = rawContent.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
        if (lines.length < 2) throw new Error("Validation error: CSV must include header and at least one row.");
        const headers = lines[0].split(",").map((h) => h.trim().toLowerCase());
        for (let i = 1; i < lines.length; i++) {
          const cols = lines[i].split(",").map((c) => c.trim());
          const get = (name: string) => {
            const idx = headers.indexOf(name);
            return idx >= 0 ? (cols[idx] ?? "") : "";
          };
          const key = get("nt_host") || get("dns") || get("ip") || get("key");
          if (!key || cols.some((c) => hasInjection(c))) {
            report.skipped++;
            report.skipped_reasons.push(`Row ${i + 1} (${key || "empty"}): rejected by prompt-injection/validation guard.`);
            continue;
          }
          const ip = get("ip");
          const procs = get("expected_processes") ? get("expected_processes").split(/[;|]/).map((s) => s.trim()).filter(Boolean) : [];
          staticEntries.unshift({
            id: `stc_csv_${Date.now()}_${i}`,
            tenant_id: tid,
            kind: "asset_identity",
            key,
            aliases: get("dns") && get("dns") !== key ? [get("dns")] : [],
            title: get("title") || `${key} (Splunk ES A&I)`,
            body: get("notes") || `Imported from Splunk ES Asset & Identity CSV.`,
            priority: get("priority") || "medium",
            bunit: get("bunit"),
            owner: get("owner"),
            category_tags: get("category") ? get("category").split(/[;|]/).map((s) => s.trim()).filter(Boolean) : [],
            expected_ips: ip ? [ip] : [],
            expected_processes: procs,
            predicates: [],
            source: "splunk_es_ai_csv",
            created_at: now,
            updated_at: now,
          });
          report.imported++;
        }
      }
      emitSyncEvent("static_context_updated");
      return report;
    },

    list_entity_suggestions: (a: Record<string, unknown>) => {
      const tid = typeof a.tenantId === "string" ? a.tenantId.trim().toLowerCase() : "";
      const st = typeof a.status === "string" ? a.status.trim().toLowerCase() : "";
      return suggestions.filter((s) => {
        if (tid && tid !== "all" && s.tenant_id.toLowerCase() !== tid) return false;
        if (st && st !== "all" && s.status.toLowerCase() !== st) return false;
        return true;
      });
    },

    resolve_entity_suggestion: (a: Record<string, unknown>) => {
      const id = String(a.suggestionId ?? "");
      const action = String(a.action ?? "").toLowerCase();
      const customLesson = typeof a.customLesson === "string" ? a.customLesson.trim() : "";
      const sug = suggestions.find((s) => s.suggestion_id === id);
      if (!sug) throw new Error(`Suggestion ${id} not found.`);

      const now = new Date().toISOString();
      if (action === "dismiss") {
        sug.status = "dismissed";
      } else if (action === "map_static") {
        let existing = staticEntries.find(
          (e) => e.tenant_id.toLowerCase() === sug.tenant_id.toLowerCase() && e.key.toLowerCase() === sug.entity_name.toLowerCase(),
        );
        if (!existing) {
          existing = {
            id: `stc_map_${Date.now()}`,
            tenant_id: sug.tenant_id,
            kind: sug.recommended_static_kind,
            key: sug.entity_name,
            aliases: [],
            title: `${sug.entity_name} (${sug.entity_type})`,
            body: sug.reason,
            priority: "medium",
            bunit: "SOC",
            owner: "analyst.demo",
            category_tags: [sug.entity_type],
            expected_ips: [],
            expected_processes: [],
            predicates: [],
            source: "drift_map",
            created_at: now,
            updated_at: now,
          };
          staticEntries.unshift(existing);
        }
        if (sug.kind === "unexpected_process" && sug.observed_value && !existing.expected_processes.includes(sug.observed_value)) {
          existing.expected_processes.push(sug.observed_value);
        }
        if (sug.kind === "ip_host_drift" && sug.observed_value && !existing.expected_ips.includes(sug.observed_value)) {
          existing.expected_ips.push(sug.observed_value);
        }
        existing.updated_at = now;
        for (const ent of entities) {
          if (ent.entity_id === sug.entity_id || ent.canonical_name.toLowerCase() === sug.entity_name.toLowerCase()) {
            ent.mapping_status = "verified";
            ent.priority = existing.priority;
            ent.owner = existing.owner;
            ent.bunit = existing.bunit;
          }
        }
        sug.status = "accepted";
      } else if (action === "teach_lesson") {
        const lessonText = customLesson || `${sug.title}: ${sug.reason}`;
        if (hasInjection(lessonText)) {
          throw new Error("Security policy blocked lesson: prompt-injection pattern detected.");
        }
        knowledge.unshift({
          id: `lrn_drift_${Date.now()}`,
          tenant_id: sug.tenant_id,
          tenant_field: "tenant",
          tenant_scope: "tenant",
          category: sug.kind === "unexpected_process" ? "fp_baseline" : "environment_baseline",
          title: sug.title.slice(0, 72),
          lesson: lessonText.slice(0, 500),
          status: "approved",
          source: "drift_teach",
          tags: ["entity-drift", sug.entity_type],
          use_count: 1,
          seen_count: 1,
          created_at: now,
        });
        sug.status = "accepted";
      } else {
        throw new Error(`Unsupported action: ${action}`);
      }
      sug.updated_at = now;
      emitSyncEvent("knowledge_updated");
      return { ...sug };
    },
  };
}
