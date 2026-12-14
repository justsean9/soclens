import { describe, expect, it } from "vitest";
import {
  DEFAULT_BUILTIN_SAVED_COMMANDS,
  extractTemplateVariables,
  interpolateTemplate,
} from "../lib/savedCommandVars";

describe("savedCommandVars", () => {
  it("extracts unique variables in appearance order and trims surrounding spaces", () => {
    const tpl =
      "Investigate {{host_or_user}} in {{ tenant }} then pivot on {{host_or_user}} and {{ioc-value}}";
    expect(extractTemplateVariables(tpl)).toEqual([
      "host_or_user",
      "tenant",
      "ioc-value",
    ]);
  });

  it("caps extracted variables at 12 unique placeholders", () => {
    const tpl = Array.from({ length: 18 }, (_, i) => `{{var_${i + 1}}}`).join(" ");
    const vars = extractTemplateVariables(tpl);
    expect(vars).toHaveLength(12);
    expect(vars[0]).toBe("var_1");
    expect(vars[11]).toBe("var_12");
  });

  it("ignores empty, disallowed-character, or overlong (>40 char) placeholders", () => {
    const overlong = `{{${"a".repeat(41)}}}`;
    const tpl = `{{}} {{   }} {{bad!name}} {{bad.name}} ${overlong} {{valid_name}}`;
    expect(extractTemplateVariables(tpl)).toEqual(["valid_name"]);
  });

  it("performs safe plain-string interpolation without regex replacement injection", () => {
    const tpl = "Pivot on {{indicator}} for {{ tenant }} and keep {{missing}}";
    const out = interpolateTemplate(tpl, {
      indicator: "$&$1`203.0.113.99`",
      tenant: "acme-prod",
    });
    expect(out).toBe("Pivot on $&$1`203.0.113.99` for acme-prod and keep {{missing}}");
  });

  it("returns empty array/string safely on empty templates", () => {
    expect(extractTemplateVariables("")).toEqual([]);
    expect(interpolateTemplate("", { a: "1" })).toBe("");
  });

  it("ships 6 curated built-in SOC saved commands with valid metadata", () => {
    expect(DEFAULT_BUILTIN_SAVED_COMMANDS).toHaveLength(6);
    for (const cmd of DEFAULT_BUILTIN_SAVED_COMMANDS) {
      expect(cmd.is_builtin).toBe(true);
      expect(cmd.scope).toBe("shared");
      expect(cmd.owner).toBe("system");
      expect(cmd.title.length).toBeGreaterThan(0);
      expect(cmd.prompt_template.length).toBeGreaterThan(0);
    }
  });
});
