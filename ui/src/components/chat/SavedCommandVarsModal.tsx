import { useEffect, useMemo, useState } from "react";
import { Bookmark, Sparkles } from "lucide-react";
import {
  extractTemplateVariables,
  interpolateTemplate,
  type SavedCommandItem,
} from "../../lib/savedCommandVars";
import { Badge } from "../ui/badge";
import { Button } from "../ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Input } from "../ui/input";

export interface SavedCommandVarsModalProps {
  open: boolean;
  command: SavedCommandItem | null;
  defaultTenant?: string;
  onOpenChange: (open: boolean) => void;
  onInsert: (filledPrompt: string, command: SavedCommandItem) => void;
}

function formatVarLabel(name: string): string {
  return name
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function SavedCommandVarsModal({
  open,
  command,
  defaultTenant = "",
  onOpenChange,
  onInsert,
}: SavedCommandVarsModalProps) {
  const variables = useMemo(
    () => (command ? extractTemplateVariables(command.prompt_template) : []),
    [command],
  );
  const [values, setValues] = useState<Record<string, string>>({});

  useEffect(() => {
    if (!open || !command) return;
    const initial: Record<string, string> = {};
    for (const v of extractTemplateVariables(command.prompt_template)) {
      if (v.toLowerCase() === "tenant" && defaultTenant) {
        initial[v] = defaultTenant;
      } else {
        initial[v] = "";
      }
    }
    setValues(initial);
  }, [open, command, defaultTenant]);

  const previewText = useMemo(() => {
    if (!command) return "";
    const filledMap: Record<string, string> = {};
    for (const v of variables) {
      const val = values[v]?.trim();
      if (val) filledMap[v] = val;
    }
    return interpolateTemplate(command.prompt_template, filledMap);
  }, [command, variables, values]);

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!command) return;
    const filledMap: Record<string, string> = {};
    for (const v of variables) {
      const val = values[v]?.trim();
      if (val) filledMap[v] = val;
    }
    const result = interpolateTemplate(command.prompt_template, filledMap);
    onInsert(result, command);
    onOpenChange(false);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-lg" data-testid="saved-command-vars-modal">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Bookmark className="h-4 w-4 text-accent-bright" aria-hidden="true" />
            <span>{command?.title ?? "Fill Command Variables"}</span>
            {command && (
              <Badge
                variant={command.scope === "shared" ? "cyan" : "secondary"}
                className="text-[0.625rem]"
              >
                {command.scope === "shared" ? "Team" : "Personal"}
              </Badge>
            )}
          </DialogTitle>
          <DialogDescription>
            {command?.description ||
              "Fill in the placeholder values below. The prompt is inserted into your composer for review before sending."}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-3">
          <div className="space-y-2.5">
            {variables.map((varName, idx) => {
              const inputId = `saved-cmd-var-${idx}`;
              return (
                <div key={varName} className="space-y-1">
                  <label
                    htmlFor={inputId}
                    className="flex items-center justify-between text-xs font-medium text-bright"
                  >
                    <span>{formatVarLabel(varName)}</span>
                    <span className="font-mono text-[0.625rem] text-dim">{`{{${varName}}}`}</span>
                  </label>
                  <Input
                    id={inputId}
                    autoFocus={idx === 0}
                    value={values[varName] ?? ""}
                    onChange={(e) =>
                      setValues((prev) => ({ ...prev, [varName]: e.target.value }))
                    }
                    placeholder={`Enter ${formatVarLabel(varName).toLowerCase()}...`}
                    className="h-8 text-xs"
                  />
                </div>
              );
            })}
          </div>

          <div className="space-y-1">
            <div className="flex items-center gap-1 text-[0.6875rem] font-medium text-muted-foreground">
              <Sparkles className="h-3 w-3 text-cyan-bright" aria-hidden="true" />
              <span>Prompt Preview</span>
            </div>
            <pre
              data-testid="saved-command-preview"
              className="max-h-36 overflow-y-auto whitespace-pre-wrap break-words rounded-lg border border-border bg-deep p-2.5 font-mono text-[0.6875rem] text-foreground"
            >
              {previewText}
            </pre>
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onOpenChange(false)}
            >
              Cancel
            </Button>
            <Button type="submit" size="sm" variant="default">
              Insert into Composer
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
