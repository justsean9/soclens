import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertTriangle, Check, Code2, Copy, Play, Sparkles, XCircle } from "lucide-react";
import {
  getEphemeralUiState,
  loadWorkspaceUiState,
  saveWorkspaceUiStatePatch,
  updateEphemeralUiState,
} from "../../lib/workspaceUiState";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import { Textarea } from "../../components/ui/textarea";
import {
  ALL_SIGMA_DIALECTS,
  sigmaStudioApi,
  type SigmaDialect,
  type SigmaDialectResult,
  type SigmaTranspileResponse,
  type SigmaValidateLiveResponse,
  type SigmaValidationTargetKind,
  type SigmaValidationTargetStatus,
} from "../../ipc/sigmaStudioApi";
import { SigmaLiveValidationPanel } from "./SigmaLiveValidationPanel";
import { useSafeTimeout } from "../../hooks/useSafeTimeout";
import {
  SIGMA_DIALECT_META,
  SIGMA_PIPELINE_OPTIONS,
  SIGMA_STARTER_TEMPLATES,
} from "./sigmaStudioTemplates";

export interface SigmaStudioWorkbenchProps {
  onStatus: (msg: string) => void;
}

export function SigmaStudioWorkbench({ onStatus }: SigmaStudioWorkbenchProps) {
  const savedToolsRef = useRef(loadWorkspaceUiState().tools);
  const scheduleTimeout = useSafeTimeout();
  const [selectedTemplateId, setSelectedTemplateId] = useState<string>(
    () =>
      SIGMA_STARTER_TEMPLATES.some((t) => t.id === savedToolsRef.current.sigmaTemplateId)
        ? savedToolsRef.current.sigmaTemplateId
        : SIGMA_STARTER_TEMPLATES[0].id,
  );
  const [yaml, setYaml] = useState<string>(() => {
    const ephYaml = getEphemeralUiState().sigmaYaml;
    if (ephYaml !== null) return ephYaml;
    const tpl = SIGMA_STARTER_TEMPLATES.find((t) => t.id === savedToolsRef.current.sigmaTemplateId);
    return tpl?.yaml ?? SIGMA_STARTER_TEMPLATES[0].yaml;
  });
  const [pipeline, setPipeline] = useState<string>(() => savedToolsRef.current.sigmaPipeline);
  const [activeDialect, setActiveDialect] = useState<SigmaDialect>(
    () => (savedToolsRef.current.sigmaDialect as SigmaDialect) || "spl",
  );

  const [transpileBusy, setTranspileBusy] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [transpileResponse, setTranspileResponse] = useState<SigmaTranspileResponse | null>(
    () => getEphemeralUiState().sigmaTranspileResponse,
  );
  const [copiedDialect, setCopiedDialect] = useState<SigmaDialect | null>(null);

  const [targets, setTargets] = useState<SigmaValidationTargetStatus[]>([]);
  const [targetsLoading, setTargetsLoading] = useState(false);
  const [targetsError, setTargetsError] = useState<string | null>(null);

  const [earliest, setEarliest] = useState<string>(() => savedToolsRef.current.sigmaEarliest);
  const [latest, setLatest] = useState<string>(() => savedToolsRef.current.sigmaLatest);
  const sigmaMountedRef = useRef(false);
  const autoTranspiledRef = useRef(false);

  useEffect(() => {
    if (!sigmaMountedRef.current) {
      sigmaMountedRef.current = true;
      return;
    }
    saveWorkspaceUiStatePatch("tools", {
      sigmaTemplateId: selectedTemplateId,
      sigmaPipeline: pipeline,
      sigmaDialect: activeDialect,
      sigmaEarliest: earliest,
      sigmaLatest: latest,
    });
  }, [selectedTemplateId, pipeline, activeDialect, earliest, latest]);

  useEffect(() => {
    updateEphemeralUiState({ sigmaYaml: yaml, sigmaTranspileResponse: transpileResponse });
  }, [yaml, transpileResponse]);
  const [validatingTarget, setValidatingTarget] = useState<SigmaValidationTargetKind | null>(null);
  const [validationResults, setValidationResults] = useState<
    Partial<Record<SigmaValidationTargetKind, SigmaValidateLiveResponse>>
  >({});
  const [validationErrors, setValidationErrors] = useState<
    Partial<Record<SigmaValidationTargetKind, string>>
  >({});

  const loadTargets = useCallback(async () => {
    setTargetsLoading(true);
    setTargetsError(null);
    try {
      const list = await sigmaStudioApi.validationTargets();
      setTargets(Array.isArray(list) ? list : []);
    } catch (err) {
      setTargetsError(String(err));
    } finally {
      setTargetsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadTargets();
  }, [loadTargets]);

  useEffect(() => {
    if (autoTranspiledRef.current) return;
    autoTranspiledRef.current = true;
    if (!transpileResponse && yaml.trim()) {
      void handleTranspile();
    }
  }, []);

  const resultsByDialect = useMemo(() => {
    const map: Partial<Record<SigmaDialect, SigmaDialectResult>> = {};
    for (const item of transpileResponse?.results ?? []) {
      map[item.target] = item;
    }
    return map;
  }, [transpileResponse]);

  function handleTemplateChange(templateId: string) {
    setSelectedTemplateId(templateId);
    const tpl = SIGMA_STARTER_TEMPLATES.find((t) => t.id === templateId);
    if (tpl) {
      setYaml(tpl.yaml);
      setParseError(null);
      onStatus(`Loaded Sigma template: ${tpl.label}.`);
    }
  }

  async function handleTranspile() {
    const trimmed = yaml.trim();
    if (!trimmed) {
      setParseError("Sigma YAML input is empty. Paste a Sigma rule or select a starter template.");
      return;
    }
    setTranspileBusy(true);
    setParseError(null);
    setValidationResults({});
    setValidationErrors({});
    try {
      const response = await sigmaStudioApi.transpile({
        yaml,
        targets: [...ALL_SIGMA_DIALECTS],
        pipeline: pipeline === "__default__" ? null : pipeline,
      });
      if (!response || !Array.isArray(response.results)) {
        return;
      }
      setTranspileResponse(response);
      const okCount = response.results.filter((r) => r.query && !r.error).length;
      onStatus(
        `Transpiled ${response.rule_title || "Sigma rule"} (${okCount}/${response.results.length} dialects succeeded).`,
      );
    } catch (err) {
      const msg = String(err);
      setParseError(msg);
      onStatus(`Sigma transpile failed: ${msg}`);
    } finally {
      setTranspileBusy(false);
    }
  }

  async function handleCopyQuery(dialect: SigmaDialect, query: string) {
    try {
      await navigator.clipboard?.writeText(query);
      setCopiedDialect(dialect);
      onStatus(`Copied ${dialect.toUpperCase()} query to clipboard.`);
      scheduleTimeout(() => {
        setCopiedDialect((prev) => (prev === dialect ? null : prev));
      }, 1800);
    } catch (err) {
      onStatus(`Copy failed: ${String(err)}`);
    }
  }

  async function handleValidateLive(target: SigmaValidationTargetKind, query: string) {
    setValidatingTarget(target);
    setValidationErrors((prev) => {
      const next = { ...prev };
      delete next[target];
      return next;
    });
    try {
      const res = await sigmaStudioApi.validateLive({
        target,
        query,
        earliest: earliest.trim() || null,
        latest: latest.trim() || null,
      });
      setValidationResults((prev) => ({ ...prev, [target]: res }));
      onStatus(
        res.valid
          ? `${target === "splunk" ? "Splunk" : "Loki"} validation passed (${res.execution_ms} ms).`
          : `${target === "splunk" ? "Splunk" : "Loki"} validation reported issues.`,
      );
    } catch (err) {
      const msg = String(err);
      setValidationErrors((prev) => ({ ...prev, [target]: msg }));
      onStatus(`Live validation failed (${target}): ${msg}`);
    } finally {
      setValidatingTarget(null);
    }
  }

  const splQuery = resultsByDialect.spl?.query ?? null;
  const logqlQuery = resultsByDialect.logql?.query ?? null;
  const yamlLineCount = yaml ? yaml.split(/\r?\n/).length : 0;

  return (
    <div className="flex min-h-full flex-1 flex-col gap-3.5" data-testid="sigma-studio-workbench">
      <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 rounded-md border border-border bg-bar px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <Sparkles className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
            <label
              htmlFor="sigma-template-select"
              className="text-xs font-medium text-muted-foreground"
            >
              Template
            </label>
          </div>
          <Select value={selectedTemplateId} onValueChange={handleTemplateChange}>
            <SelectTrigger
              id="sigma-template-select"
              aria-label="Starter Sigma template"
              className="h-7 w-64 text-xs xl:w-72"
            >
              <SelectValue placeholder="Select template" />
            </SelectTrigger>
            <SelectContent>
              {SIGMA_STARTER_TEMPLATES.map((tpl) => (
                <SelectItem key={tpl.id} value={tpl.id}>
                  {tpl.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          <label
            htmlFor="sigma-pipeline-select"
            className="ml-1 text-xs font-medium text-muted-foreground"
          >
            Pipeline
          </label>
          <Select value={pipeline} onValueChange={setPipeline}>
            <SelectTrigger
              id="sigma-pipeline-select"
              aria-label="Transpiler pipeline"
              className="h-7 w-48 text-xs xl:w-56"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {SIGMA_PIPELINE_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value}>
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-center gap-2">
          {transpileResponse?.rule_title && (
            <Badge
              variant="outline"
              title={transpileResponse.rule_title}
              className="max-w-[220px] truncate xl:max-w-[380px] 2xl:max-w-[540px]"
            >
              {transpileResponse.rule_title}
            </Badge>
          )}
          <Button
            type="button"
            size="sm"
            disabled={transpileBusy}
            onClick={() => void handleTranspile()}
          >
            <Play className="h-3 w-3" aria-hidden="true" />
            {transpileBusy ? "Transpiling..." : "Transpile Rule"}
          </Button>
        </div>
      </div>

      {parseError && (
        <div
          id="sigma-yaml-error"
          role="alert"
          className="flex shrink-0 items-start gap-2 rounded-md border border-destructive/60 bg-destructive-bg px-3 py-2 text-xs text-destructive-bright"
        >
          <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          <span>{parseError}</span>
        </div>
      )}

      <div className="grid min-h-[380px] flex-1 grid-cols-1 gap-4 lg:grid-cols-2 lg:items-stretch">
        <section aria-label="Sigma YAML Editor" className="flex min-h-[360px] flex-1 flex-col gap-1.5">
          <div className="flex shrink-0 items-center justify-between gap-2">
            <label
              htmlFor="sigma-studio-yaml-input"
              className="text-xs font-semibold text-bright"
            >
              Sigma Rule YAML
            </label>
            <div className="flex items-center gap-3 text-[0.6875rem] text-muted-foreground">
              <span className="font-mono">{yamlLineCount} lines</span>
              <span>Ctrl/Cmd + Enter to transpile</span>
            </div>
          </div>
          <Textarea
            id="sigma-studio-yaml-input"
            aria-invalid={parseError ? true : undefined}
            aria-describedby={parseError ? "sigma-yaml-error" : undefined}
            rows={18}
            spellCheck={false}
            className="min-h-[320px] flex-1 resize-none font-mono text-xs leading-relaxed"
            placeholder="Paste or author a Sigma YAML rule..."
            value={yaml}
            onChange={(e) => {
              setYaml(e.target.value);
              if (parseError) setParseError(null);
            }}
            onKeyDown={(e) => {
              if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                e.preventDefault();
                void handleTranspile();
              }
            }}
          />
        </section>

        <section aria-label="Transpiled Query Output" className="flex min-h-[360px] flex-1 flex-col gap-2">
          <div className="flex shrink-0 items-center justify-between">
            <div className="flex items-center gap-1.5">
              <Code2 className="h-3.5 w-3.5 text-cyan-bright" aria-hidden="true" />
              <span className="text-xs font-semibold text-bright">Transpiled Dialects</span>
            </div>
            {transpileResponse?.rule_id && (
              <span className="font-mono text-[0.65625rem] text-muted-foreground">
                ID: {transpileResponse.rule_id}
              </span>
            )}
          </div>

          <Tabs
            value={activeDialect}
            onValueChange={(val) => setActiveDialect(val as SigmaDialect)}
            className="flex min-h-0 flex-1 flex-col"
          >
            <TabsList aria-label="Query dialects" className="w-full shrink-0 justify-start">
              {SIGMA_DIALECT_META.map((dialect) => {
                const res = resultsByDialect[dialect.id];
                const hasError = Boolean(res?.error);
                const hasWarnings = Boolean(res && res.warnings.length > 0);
                return (
                  <TabsTrigger
                    key={dialect.id}
                    value={dialect.id}
                    className="gap-1.5"
                  >
                    <span>{dialect.label}</span>
                    {hasError && (
                      <span
                        className="h-1.5 w-1.5 rounded-full bg-destructive-bright"
                        aria-label="dialect error"
                      />
                    )}
                    {!hasError && hasWarnings && (
                      <span
                        className="h-1.5 w-1.5 rounded-full bg-warn-bright"
                        aria-label="dialect warning"
                      />
                    )}
                  </TabsTrigger>
                );
              })}
            </TabsList>

            {SIGMA_DIALECT_META.map((dialect) => {
              const res = resultsByDialect[dialect.id];
              const query = res?.query ?? null;
              const isCopied = copiedDialect === dialect.id;

              return (
                <TabsContent
                  key={dialect.id}
                  value={dialect.id}
                  className="mt-2 flex min-h-0 flex-1 flex-col gap-2.5 data-[state=inactive]:hidden"
                >
                  <Card className="flex min-h-0 flex-1 flex-col gap-2.5 bg-bar p-3.5">
                    <div className="flex shrink-0 items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <strong className="text-xs text-bright">{dialect.fullName}</strong>
                        {dialect.liveTarget && (
                          <Badge variant="cyan">
                            Live: {dialect.liveTarget === "splunk" ? "Splunk" : "Loki"}
                          </Badge>
                        )}
                      </div>
                      <Button
                        type="button"
                        variant="secondary"
                        size="xs"
                        disabled={!query}
                        aria-label={`Copy ${dialect.label} query`}
                        onClick={() => {
                          if (query) void handleCopyQuery(dialect.id, query);
                        }}
                      >
                        {isCopied ? (
                          <Check className="h-3 w-3 text-ok-bright" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3" aria-hidden="true" />
                        )}
                        {isCopied ? "Copied" : "Copy"}
                      </Button>
                    </div>

                    {!res ? (
                      <div className="flex flex-1 items-center justify-center rounded border border-dashed border-border bg-deep p-4 text-xs text-muted-foreground">
                        Click &ldquo;Transpile Rule&rdquo; to compile this Sigma YAML into {dialect.fullName}.
                      </div>
                    ) : (
                      <>
                        {res.error && (
                          <div
                            role="alert"
                            className="flex shrink-0 items-start gap-2 rounded border border-destructive/60 bg-destructive-bg px-2.5 py-2 text-xs text-destructive-bright"
                          >
                            <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                            <span>{res.error}</span>
                          </div>
                        )}

                        {query ? (
                          <pre
                            data-testid={`sigma-query-${dialect.id}`}
                            className="min-h-[260px] flex-1 overflow-auto whitespace-pre-wrap break-words rounded border border-border bg-deep p-3.5 font-mono text-xs leading-relaxed text-foreground"
                          >
                            <code>{query}</code>
                          </pre>
                        ) : !res.error ? (
                          <div className="flex flex-1 items-center justify-center rounded border border-border bg-deep p-3 text-xs text-muted-foreground">
                            No query generated for {dialect.label}.
                          </div>
                        ) : null}

                        {res.warnings.length > 0 && (
                          <div
                            role="status"
                            className="shrink-0 space-y-1 rounded border border-warn/60 bg-warn-bg px-2.5 py-2 text-[0.71875rem] text-warn-bright"
                          >
                            <div className="flex items-center gap-1.5 font-semibold">
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                              <span>Warnings ({res.warnings.length})</span>
                            </div>
                            <ul className="list-disc space-y-0.5 pl-4">
                              {res.warnings.map((w, idx) => (
                                <li key={`${dialect.id}-warn-${idx}`}>{w}</li>
                              ))}
                            </ul>
                          </div>
                        )}
                      </>
                    )}
                  </Card>
                </TabsContent>
              );
            })}
          </Tabs>
        </section>
      </div>

      <SigmaLiveValidationPanel
        targets={targets}
        targetsLoading={targetsLoading}
        targetsError={targetsError}
        splQuery={splQuery}
        logqlQuery={logqlQuery}
        earliest={earliest}
        latest={latest}
        onEarliestChange={setEarliest}
        onLatestChange={setLatest}
        onRefreshTargets={() => void loadTargets()}
        onValidate={(target, query) => void handleValidateLive(target, query)}
        validatingTarget={validatingTarget}
        validationResults={validationResults}
        validationErrors={validationErrors}
      />
    </div>
  );
}
