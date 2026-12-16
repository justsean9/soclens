import { Loader2, Package } from "lucide-react";
import { Badge } from "../../components/ui/badge";
import { Input } from "../../components/ui/input";
import { Textarea } from "../../components/ui/textarea";
import type { ServiceNowCatalogItemDetailResult } from "../../types";
import { TRIO_SELECT_CLS } from "./trioShared";
import { SearchableSelectField, type SelectOptionItem } from "./ServiceNowHydratedFields";

export interface ServiceNowCatalogSectionProps {
  catItemSysId: string;
  catalogOptions: SelectOptionItem[];
  hydrating: boolean;
  loadingCatalogItem: boolean;
  catalogDetail: ServiceNowCatalogItemDetailResult | null;
  catalogVariables: Record<string, string>;
  onCatalogItemChange: (sysId: string) => void;
  onCatalogVariableChange: (name: string, value: string) => void;
}

export function ServiceNowCatalogSection({
  catItemSysId,
  catalogOptions,
  hydrating,
  loadingCatalogItem,
  catalogDetail,
  catalogVariables,
  onCatalogItemChange,
  onCatalogVariableChange,
}: ServiceNowCatalogSectionProps) {
  return (
    <div className="space-y-2.5 rounded-md border border-cyan/40 bg-cyan-bg/10 p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="flex items-center gap-1.5 text-[0.6875rem] font-semibold text-bright">
          <Package className="h-3.5 w-3.5 text-cyan-bright" />
          Service Catalog Item (Optional)
        </span>
        <Badge variant="outline" className="text-[0.625rem]">
          {catItemSysId ? "Service Catalog API" : "Direct Table API RITM"}
        </Badge>
      </div>

      <SearchableSelectField
        label="Catalog Item (sc_cat_item)"
        ariaLabel="ServiceNow Catalog Item"
        placeholder="Filter catalog items..."
        emptyOptionLabel="Direct Table API RITM (no Catalog Item)"
        value={catItemSysId}
        options={catalogOptions}
        loading={hydrating}
        onChange={onCatalogItemChange}
      />

      {loadingCatalogItem && (
        <div className="flex items-center gap-1.5 text-[0.6875rem] text-dim">
          <Loader2 className="h-3 w-3 animate-spin" />
          Loading catalog item variable schema...
        </div>
      )}

      {catItemSysId && !loadingCatalogItem && catalogDetail && (
        <div className="space-y-2 rounded border border-border bg-deep/75 p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-1.5">
            <span className="text-[0.6875rem] font-semibold text-bright">{catalogDetail.name}</span>
            <Badge variant="secondary" className="text-[0.625rem]">
              {catalogDetail.variables.length} variable(s)
            </Badge>
          </div>
          {catalogDetail.short_description && (
            <p className="text-[0.6875rem] text-muted-foreground">{catalogDetail.short_description}</p>
          )}
          {catalogDetail.variables.length === 0 ? (
            <p className="text-[0.6875rem] text-dim">No custom variables required for this catalog item.</p>
          ) : (
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {catalogDetail.variables.map((v) => {
                const val = catalogVariables[v.name] ?? "";
                const ft = v.field_type.toLowerCase();
                const isBool = ft === "checkbox" || ft === "boolean" || ft === "yes_no";
                const isMulti = ft.includes("multi") || ft === "textarea";
                return (
                  <label
                    key={v.name}
                    className={isMulti ? "space-y-1 sm:col-span-2" : "space-y-1"}
                  >
                    <span className="flex items-center gap-1 text-[0.6875rem] font-semibold text-muted-foreground">
                      <span>{v.label}</span>
                      {v.mandatory && <span className="text-destructive-bright">*</span>}
                      {v.reference && (
                        <span className="font-mono text-[0.59375rem] text-dim">({v.reference})</span>
                      )}
                    </span>
                    {v.choices.length > 0 ? (
                      <select
                        aria-label={v.label}
                        value={val}
                        onChange={(e) => onCatalogVariableChange(v.name, e.target.value)}
                        className={TRIO_SELECT_CLS}
                      >
                        <option value="">Select {v.label}...</option>
                        {v.choices.map((ch) => (
                          <option key={ch.value} value={ch.value}>
                            {ch.label}
                          </option>
                        ))}
                      </select>
                    ) : isBool ? (
                      <select
                        aria-label={v.label}
                        value={val || "false"}
                        onChange={(e) => onCatalogVariableChange(v.name, e.target.value)}
                        className={TRIO_SELECT_CLS}
                      >
                        <option value="true">Yes (true)</option>
                        <option value="false">No (false)</option>
                      </select>
                    ) : isMulti ? (
                      <Textarea
                        aria-label={v.label}
                        rows={2}
                        value={val}
                        onChange={(e) => onCatalogVariableChange(v.name, e.target.value)}
                        placeholder={v.reference ? `Reference: ${v.reference}` : `Enter ${v.label}...`}
                      />
                    ) : (
                      <Input
                        aria-label={v.label}
                        value={val}
                        onChange={(e) => onCatalogVariableChange(v.name, e.target.value)}
                        placeholder={v.reference ? `Reference: ${v.reference}` : `Enter ${v.label}...`}
                      />
                    )}
                  </label>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
