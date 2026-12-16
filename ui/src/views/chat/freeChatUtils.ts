import type { ChatMessage } from "../../types";

export function formatMessagesMarkdown(title: string, msgs: ChatMessage[]): string {
  const header = `# ${title}\n\n`;
  const body = msgs
    .map((m) => {
      const who = m.role === "user" ? "Analyst" : m.author || "SOCLens AI";
      const ts = m.created_at ? ` (${m.created_at})` : "";
      return `## ${who}${ts}\n\n${m.content}\n`;
    })
    .join("\n---\n\n");
  return header + (body || "_No messages yet._\n");
}

export function downloadMarkdown(filename: string, content: string): void {
  const blob = new Blob([content], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
