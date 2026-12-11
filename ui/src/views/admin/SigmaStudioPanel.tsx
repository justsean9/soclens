import { useEffect, useState } from "react";
import { Badge } from "../../components/ui/badge";
import { Button } from "../../components/ui/button";
import { Card } from "../../components/ui/card";
import { Input } from "../../components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "../../components/ui/select";
import { Textarea } from "../../components/ui/textarea";
import { soclensApi } from "../../ipc/client";
import type {
  SigmaConversionOutput,
  SigmaConversionProfile,
  SigmaLibraryEntry,
} from "../../types";

const DEFAULT_SIGMA_YAML = `title: Suspicious Encoded PowerShell Execution
id: 9f3c1e72-4a2b-4d6e-9c12-71a04f290001
status: test
description: Detects PowerShell invoked with -EncodedCommand
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection
level: high
`;

function buildProfile(pipeline: string): SigmaConversionProfile {
  return {
    name: pipeline,
    pipeline,
    index_map: {},
    default_index: "main",
    index_override: null,
    sourcetype_map: {},
    field_map: {},
    table_fields: ["_time", "host", "user", "Image", "CommandLine"],
    suppress_fields: ["host", "user"],
    tenant_field: null,
    cron_schedule: "*/15 * * * *",
    earliest_time: "-20m@m",
    latest_time: "now",
    suppress_period: "1h",
    stanza_prefix: "SOCLens",
    security_domain: "endpoint",
    split_by_index: false,
  };
}

export function SigmaStudioPanel({ onStatus }: { onStatus: (msg: string) => void }) {
  const [sigmaYaml, setSigmaYaml] = useState(DEFAULT_SIGMA_YAML);
  const [pipeline, setPipeline] = useState("splunk_es");
  const [outputs, setOutputs] = useState<SigmaConversionOutput[]>([]);
  const [library, setLibrary] = useState<SigmaLibraryEntry[]>([]);
  const [folderPath, setFolderPath] = useState("");
  const [exportOutDir, setExportOutDir] = useState("");
  const [splDryRun, setSplDryRun] = useState("");
  const [dryRunResult, setDryRunResult] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    void soclensApi
      .listSigmaLibrary()
      .then((list) => {
        if (Array.isArray(list)) setLibrary(list);
      })
      .catch(() => {});
  }, []);

  async function handleConvert() {
    setBusy(true);
    try {
      const results = await soclensApi.convertSigma(sigmaYaml, buildProfile(pipeline));
      setOutputs(results);
      if (results.length > 0) setSplDryRun(results[0].spl);
      onStatus(`Converted ${results.length} Sigma rule(s) natively.`);
    } catch (err) {
      onStatus(`Sigma conversion error: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleScanFolder() {
    if (!folderPath.trim()) return onStatus("Enter a local Sigma rules directory path.");
    setBusy(true);
    try {
      const entries = await soclensApi.scanSigmaFolder(folderPath.trim());
      setLibrary(entries);
      onStatus(`Indexed ${entries.length} Sigma rule(s) from ${folderPath}.`);
    } catch (err) {
      onStatus(`Sigma folder scan error: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleBulkExport() {
    if (!folderPath.trim() || !exportOutDir.trim()) {
      return onStatus("Provide both input Sigma directory and output export directory.");
    }
    setBusy(true);
    try {
      const res = await soclensApi.exportSigmaBulk(
        folderPath.trim(),
        exportOutDir.trim(),
        buildProfile(pipeline),
      );
      onStatus(`Exported ${res.exported_rules}/${res.total_rules} rule(s).`);
    } catch (err) {
      onStatus(`Bulk export failed: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  async function handleDryRun() {
    if (!splDryRun.trim()) return;
    setBusy(true);
    try {
      const res = await soclensApi.dryRunSplunkQuery(splDryRun);
      setDryRunResult(JSON.stringify(res, null, 2));
      onStatus("Splunk SPL dry-run guard evaluated.");
    } catch (err) {
      setDryRunResult(`Blocked / Error: ${String(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs text-muted-foreground">Pipeline:</span>
        <Select value={pipeline} onValueChange={setPipeline}>
          <SelectTrigger className="w-60">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="splunk_es">Splunk ES + CIM + S1QL</SelectItem>
            <SelectItem value="splunk_cim">Splunk CIM Focus</SelectItem>
            <SelectItem value="sentinelone">SentinelOne Focus</SelectItem>
          </SelectContent>
        </Select>
        <Button size="sm" disabled={busy} onClick={() => void handleConvert()}>
          {busy ? "Compiling..." : "Convert Sigma"}
        </Button>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="space-y-1.5">
          <label htmlFor="sigmaYamlArea" className="text-xs font-semibold text-bright">
            Sigma YAML Source
          </label>
          <Textarea
            id="sigmaYamlArea"
            rows={18}
            className="font-mono text-[11.5px]"
            value={sigmaYaml}
            onChange={(e) => setSigmaYaml(e.target.value)}
          />
        </div>

        <div className="space-y-2.5">
          <div className="text-xs font-semibold text-bright">Compiled Detection Targets</div>
          {outputs.length === 0 ? (
            <Card className="border-dashed p-4 text-xs text-muted-foreground">
              Click &ldquo;Convert Sigma&rdquo; to compile YAML natively in Rust.
            </Card>
          ) : (
            outputs.map((out, idx) => (
              <div key={`${out.rule_id}-${idx}`} className="space-y-2">
                <div className="flex items-center gap-2 text-xs">
                  <strong className="text-bright">{out.title}</strong>
                  <Badge variant="warn">{out.level}</Badge>
                  <span className="text-dim">{out.logsource_summary}</span>
                </div>
                {(
                  [
                    ["Splunk SPL", out.spl],
                    ["Splunk CIM tstats", out.cim_tstats],
                    ["Splunk ES savedsearches.conf", out.savedsearch_stanza],
                    ["SentinelOne S1QL", out.s1ql],
                  ] as const
                ).map(([label, code]) => (
                  <Card key={label} className="sl-card space-y-1.5 border-border/60 bg-card p-3">
                    <div className="flex items-center justify-between">
                      <strong className="text-[11.5px] text-cyan-bright">{label}</strong>
                      <Button
                        variant="secondary"
                        size="xs"
                        onClick={() => {
                          void navigator.clipboard?.writeText(code);
                          onStatus(`Copied ${label}.`);
                        }}
                      >
                        Copy
                      </Button>
                    </div>
                    <pre className="whitespace-pre-wrap break-words rounded-md bg-deep/85 p-2.5 font-mono text-[11px] text-foreground">
                      {code}
                    </pre>
                  </Card>
                ))}
                {out.warnings.length > 0 && (
                  <div className="text-[11px] text-warn-bright">
                    Warnings: {out.warnings.join("; ")}
                  </div>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 border-t border-border/50 pt-4 lg:grid-cols-2">
        <Card className="sl-card space-y-2 border-border/60 bg-card p-3.5">
          <strong className="text-xs text-bright">Local Sigma Library &amp; Bulk Export</strong>
          <Input
            placeholder="/path/to/sigma/rules"
            value={folderPath}
            onChange={(e) => setFolderPath(e.target.value)}
          />
          <Input
            placeholder="/path/to/exported-detections"
            value={exportOutDir}
            onChange={(e) => setExportOutDir(e.target.value)}
          />
          <div className="flex gap-2">
            <Button variant="secondary" size="xs" disabled={busy} onClick={() => void handleScanFolder()}>
              Scan Folder
            </Button>
            <Button variant="secondary" size="xs" disabled={busy} onClick={() => void handleBulkExport()}>
              Bulk Export
            </Button>
          </div>
          {library.length > 0 && (
            <div className="max-h-40 space-y-1 overflow-y-auto pt-1 text-xs">
              {library.slice(0, 30).map((entry) => (
                <button
                  key={entry.source_path}
                  type="button"
                  onClick={() => entry.yaml && setSigmaYaml(entry.yaml)}
                  className="flex w-full items-center justify-between rounded border border-transparent px-2 py-1 text-left hover:border-border hover:bg-accent"
                >
                  <strong className="truncate text-foreground">{entry.title}</strong>
                  <Badge variant="secondary">{entry.level}</Badge>
                </button>
              ))}
            </div>
          )}
        </Card>

        <Card className="sl-card space-y-2 border-border/60 bg-card p-3.5">
          <strong className="text-xs text-bright">Splunk Read-Only SPL Dry-Run Guard</strong>
          <Textarea
            rows={4}
            className="font-mono text-[11px]"
            placeholder="Paste SPL query to validate against read-only guard..."
            value={splDryRun}
            onChange={(e) => setSplDryRun(e.target.value)}
          />
          <div>
            <Button variant="secondary" size="xs" disabled={busy} onClick={() => void handleDryRun()}>
              Validate SPL
            </Button>
          </div>
          {dryRunResult && (
            <pre className="whitespace-pre-wrap rounded-md bg-deep/85 p-2.5 font-mono text-[11px] text-foreground">
              {dryRunResult}
            </pre>
          )}
        </Card>
      </div>
    </div>
  );
}
