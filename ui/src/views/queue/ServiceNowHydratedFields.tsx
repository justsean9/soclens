import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import type {
  ServiceNowCatalogItemDetailResult,
  ServiceNowHydrateOptionsResult,
  ServiceNowRecordTable,
} from "../../types";
import { ServiceNowCatalogSection } from "./ServiceNowCatalogSection";
import {
  FALLBACK_CONTACT_TYPES,
  FALLBACK_IMPACT_CHOICES,
  FALLBACK_URGENCY_CHOICES,
  getTableTabSpec,
  resolveCategoryChoices,
  resolveChoiceList,
  resolveSubcategoryChoices,
  type SnowDialogFormState,
} from "./serviceNowOptions";
import { TRIO_SELECT_CLS } from "./trioShared";

export interface SelectOptionItem {
  value: string;
  label: string;
  searchText: string;
}

interface SearchableSelectFieldProps {
  label: string;
  ariaLabel: string;
  placeholder: string;
  emptyOptionLabel: string;
  value: string;
  options: SelectOptionItem[];
  loading?: boolean;
  highlight?: boolean;
  onChange: (next: string) => void;
}

export function SearchableSelectField({
  label,
  ariaLabel,
  placeholder,
  emptyOptionLabel,
  value,
  options,
  loading = false,
  highlight = false,
  onChange,
}: SearchableSelectFieldProps) {
  const [filterText, setFilterText] = useState("");
  const filtered = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return options;
    return options.filter(
      (opt) => opt.value === value || opt.searchText.toLowerCase().includes(q),
    );
  }, [options, filterText, value]);

  return (
    <div className={highlight ? "space-y-1 rounded-md border border-cyan/35 bg-cyan-bg/10 p-2" : "space-y-1"}>
      <div className="flex items-center justify-between gap-1.5">
        <span className="text-[0.6875rem] font-semibold text-muted-foreground">{label}</span>
        <span className="text-[0.625rem] text-dim">{loading ? "Loading..." : `${options.length}`}</span>
      </div>
      {options.length > 0 && (
        <div className="relative">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3 w-3 -translate-y-1/2 text-dim" />
          <input
            type="text"
            aria-label={`Filter ${ariaLabel}`}
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder={placeholder}
            className="h-6 w-full rounded border border-border/80 bg-background pl-6 pr-2 text-[0.6875rem] text-foreground placeholder:text-dim focus:outline-none focus:ring-1 focus:ring-ring"
          />
        </div>
      )}
      <select
        aria-label={ariaLabel}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={TRIO_SELECT_CLS}
        disabled={loading && options.length === 0}
      >
        <option value="">{emptyOptionLabel}</option>
        {filtered.map((opt) => (
          <option key={opt.value} value={opt.value}>
            {opt.label}
          </option>
        ))}
      </select>
    </div>
  );
}

export interface ServiceNowHydratedFieldsProps {
  table: ServiceNowRecordTable;
  hydrated: ServiceNowHydrateOptionsResult | null;
  hydrating: boolean;
  hydratingContacts: boolean;
  form: SnowDialogFormState;
  catItemSysId: string;
  catalogDetail: ServiceNowCatalogItemDetailResult | null;
  loadingCatalogItem: boolean;
  catalogVariables: Record<string, string>;
  onAccountChange: (sysId: string) => void;
  onCategoryChange: (value: string) => void;
  onPatchForm: (patch: Partial<SnowDialogFormState>) => void;
  onCatalogItemChange: (sysId: string) => void;
  onCatalogVariableChange: (name: string, value: string) => void;
}

export function ServiceNowHydratedFields({
  table,
  hydrated,
  hydrating,
  hydratingContacts,
  form,
  catItemSysId,
  catalogDetail,
  loadingCatalogItem,
  catalogVariables,
  onAccountChange,
  onCategoryChange,
  onPatchForm,
  onCatalogItemChange,
  onCatalogVariableChange,
}: ServiceNowHydratedFieldsProps) {
  const tabSpec = getTableTabSpec(table);
  const isCase = table === "sn_customerservice_case";
  const isRitm = table === "sc_req_item";

  const accountOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.accounts ?? []).map((a) => ({
        value: a.sys_id,
        label: a.number ? `${a.name} (${a.number})` : a.name,
        searchText: `${a.name} ${a.number} ${a.source_table}`,
      })),
    [hydrated?.accounts],
  );
  const contactOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.contacts ?? []).map((c) => ({
        value: c.sys_id,
        label: [c.name, c.email, c.title, c.account_name ? `[${c.account_name}]` : ""].filter(Boolean).join(" · "),
        searchText: `${c.name} ${c.email} ${c.title} ${c.account_name} ${c.phone}`,
      })),
    [hydrated?.contacts],
  );
  const productOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.products ?? []).map((p) => ({
        value: p.sys_id,
        label: [p.name, p.model_number ? `(${p.model_number})` : "", p.manufacturer].filter(Boolean).join(" "),
        searchText: `${p.name} ${p.model_number} ${p.manufacturer} ${p.class_name}`,
      })),
    [hydrated?.products],
  );
  const groupOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.groups ?? []).map((g) => ({
        value: g.sys_id,
        label: g.description ? `${g.name} — ${g.description.slice(0, 42)}` : g.name,
        searchText: `${g.name} ${g.description}`,
      })),
    [hydrated?.groups],
  );
  const assigneeOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.assignees ?? []).map((u) => ({
        value: u.sys_id,
        label: [u.name, u.email, u.title ? `(${u.title})` : ""].filter(Boolean).join(" · "),
        searchText: `${u.name} ${u.email} ${u.title}`,
      })),
    [hydrated?.assignees],
  );
  const ciOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.cis ?? []).map((ci) => ({
        value: ci.sys_id,
        label: [ci.name, ci.ip_address ? `(${ci.ip_address})` : "", ci.fqdn && ci.fqdn !== ci.name ? ci.fqdn : ""]
          .filter(Boolean)
          .join(" "),
        searchText: `${ci.name} ${ci.fqdn} ${ci.ip_address} ${ci.class_name}`,
      })),
    [hydrated?.cis],
  );
  const catalogOptions = useMemo<SelectOptionItem[]>(
    () =>
      (hydrated?.catalog_items ?? []).map((item) => ({
        value: item.sys_id,
        label: item.category ? `${item.name} [${item.category}]` : item.name,
        searchText: `${item.name} ${item.short_description} ${item.category}`,
      })),
    [hydrated?.catalog_items],
  );

  const categoryChoices = useMemo(() => resolveCategoryChoices(hydrated?.choices, table), [hydrated?.choices, table]);
  const subcategoryChoices = useMemo(() => resolveSubcategoryChoices(hydrated?.choices, form.category), [hydrated?.choices, form.category]);
  const contactTypeChoices = useMemo(() => resolveChoiceList(hydrated?.choices, "contact_type", FALLBACK_CONTACT_TYPES), [hydrated?.choices]);
  const urgencyChoices = useMemo(() => resolveChoiceList(hydrated?.choices, "urgency", FALLBACK_URGENCY_CHOICES), [hydrated?.choices]);
  const impactChoices = useMemo(() => resolveChoiceList(hydrated?.choices, "impact", FALLBACK_IMPACT_CHOICES), [hydrated?.choices]);

  return (
    <div className="space-y-3">
      {isRitm && (
        <ServiceNowCatalogSection
          catItemSysId={catItemSysId}
          catalogOptions={catalogOptions}
          hydrating={hydrating}
          loadingCatalogItem={loadingCatalogItem}
          catalogDetail={catalogDetail}
          catalogVariables={catalogVariables}
          onCatalogItemChange={onCatalogItemChange}
          onCatalogVariableChange={onCatalogVariableChange}
        />
      )}

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SearchableSelectField
          label="Account / Company"
          ariaLabel="ServiceNow Account"
          placeholder="Filter accounts..."
          emptyOptionLabel="None / Unspecified"
          value={form.accountSysId}
          options={accountOptions}
          loading={hydrating}
          highlight={isCase}
          onChange={onAccountChange}
        />
        <SearchableSelectField
          label={`${tabSpec.personLabel}${form.accountSysId ? " (Account Filtered)" : ""}`}
          ariaLabel={`ServiceNow ${tabSpec.personLabel}`}
          placeholder={`Filter ${tabSpec.personLabel.toLowerCase()}s...`}
          emptyOptionLabel="None / Unspecified"
          value={form.personSysId}
          options={contactOptions}
          loading={hydrating || hydratingContacts}
          highlight={isCase}
          onChange={(v) => onPatchForm({ personSysId: v })}
        />
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SearchableSelectField
          label="Product / Model (cmdb_model)"
          ariaLabel="ServiceNow Product"
          placeholder="Filter products or models..."
          emptyOptionLabel="None / Unspecified"
          value={form.productSysId}
          options={productOptions}
          loading={hydrating}
          highlight={isCase}
          onChange={(v) => onPatchForm({ productSysId: v })}
        />
        <SearchableSelectField
          label="Configuration Item (cmdb_ci)"
          ariaLabel="ServiceNow CMDB CI"
          placeholder="Filter hosts, FQDNs, or IPs..."
          emptyOptionLabel="None / Unspecified"
          value={form.cmdbCiSysId}
          options={ciOptions}
          loading={hydrating}
          onChange={(v) => onPatchForm({ cmdbCiSysId: v })}
        />
      </div>

      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
        <SearchableSelectField
          label="Assignment Group"
          ariaLabel="ServiceNow Assignment Group"
          placeholder="Filter assignment groups..."
          emptyOptionLabel="Default SNOW Assignment Group"
          value={form.assignmentGroupSysId}
          options={groupOptions}
          loading={hydrating}
          onChange={(v) => onPatchForm({ assignmentGroupSysId: v })}
        />
        <SearchableSelectField
          label="Assigned To"
          ariaLabel="ServiceNow Assigned To"
          placeholder="Filter assignees..."
          emptyOptionLabel="Unassigned"
          value={form.assignedToSysId}
          options={assigneeOptions}
          loading={hydrating}
          onChange={(v) => onPatchForm({ assignedToSysId: v })}
        />
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
        <label className="space-y-1">
          <span className="text-[0.6875rem] font-semibold text-muted-foreground">Category</span>
          <select aria-label="ServiceNow Category" value={form.category} onChange={(e) => onCategoryChange(e.target.value)} className={TRIO_SELECT_CLS}>
            <option value="">Unspecified</option>
            {categoryChoices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[0.6875rem] font-semibold text-muted-foreground">Subcategory</span>
          <select aria-label="ServiceNow Subcategory" value={form.subcategory} onChange={(e) => onPatchForm({ subcategory: e.target.value })} className={TRIO_SELECT_CLS}>
            <option value="">Unspecified</option>
            {subcategoryChoices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[0.6875rem] font-semibold text-muted-foreground">Contact Type</span>
          <select aria-label="ServiceNow Contact Type" value={form.contactType} onChange={(e) => onPatchForm({ contactType: e.target.value })} className={TRIO_SELECT_CLS}>
            <option value="">Default</option>
            {contactTypeChoices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[0.6875rem] font-semibold text-muted-foreground">Urgency</span>
          <select aria-label="ServiceNow Urgency" value={form.urgency} onChange={(e) => onPatchForm({ urgency: e.target.value })} className={TRIO_SELECT_CLS}>
            {urgencyChoices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[0.6875rem] font-semibold text-muted-foreground">Impact</span>
          <select aria-label="ServiceNow Impact" value={form.impact} onChange={(e) => onPatchForm({ impact: e.target.value })} className={TRIO_SELECT_CLS}>
            {impactChoices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
          </select>
        </label>
      </div>
    </div>
  );
}
