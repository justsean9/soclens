"""Google Gemini API tool schema sanitizer, payload builder, and response part extractor."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from soclens.core_config.config import normalize_llm_model_name


class LLMGeminiCodecMixin:
    """Mixin providing Gemini ``generateContent`` schema/payload encoding and part parsing."""

    @staticmethod
    def _normalize_gemini_model_id(model: str) -> str:
        cleaned = normalize_llm_model_name(model)
        if not cleaned:
            return ""
        if cleaned.lower().startswith("models/"):
            cleaned = cleaned[len("models/") :].strip()
        return normalize_llm_model_name(cleaned) or ""


    @classmethod
    def _sanitize_gemini_schema(cls, schema: Any) -> Any:
        """Recursively strip JSON Schema fields unsupported by Gemini functionDeclarations."""
        if isinstance(schema, list):
            return [cls._sanitize_gemini_schema(item) for item in schema]
        if not isinstance(schema, Mapping):
            return schema

        unsupported = {
            "additionalProperties",
            "$schema",
            "$id",
            "$defs",
            "definitions",
            "title",
            "default",
            "examples",
        }
        cleaned: dict[str, Any] = {}
        for key, val in schema.items():
            if key in unsupported:
                continue
            if key == "type" and isinstance(val, list):
                non_null = [t for t in val if isinstance(t, str) and t != "null"]
                if non_null:
                    cleaned["type"] = non_null[0]
                if "null" in val:
                    cleaned["nullable"] = True
            elif key == "properties" and isinstance(val, Mapping):
                cleaned["properties"] = {
                    str(prop_k): cls._sanitize_gemini_schema(prop_v)
                    for prop_k, prop_v in val.items()
                }
            elif key == "items":
                cleaned["items"] = cls._sanitize_gemini_schema(val)
            else:
                cleaned[key] = val
        return cleaned


    @classmethod
    def _build_gemini_tools(cls, tools: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Convert OpenAI-style tool schemas into Gemini ``functionDeclarations``."""
        declarations: list[dict[str, Any]] = []
        for tool in tools:
            if not isinstance(tool, Mapping):
                continue
            fn_raw = tool.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else tool
            name = str(fn.get("name") or "").strip()
            if not name:
                continue
            decl: dict[str, Any] = {"name": name}
            desc = fn.get("description")
            if isinstance(desc, str) and desc.strip():
                decl["description"] = desc.strip()
            params = fn.get("parameters")
            if isinstance(params, Mapping) and params:
                sanitized = cls._sanitize_gemini_schema(params)
                if isinstance(sanitized, dict) and sanitized:
                    decl["parameters"] = sanitized
            declarations.append(decl)
        return [{"functionDeclarations": declarations}] if declarations else []


    @staticmethod
    def _build_gemini_tool_config(
        tool_choice: str | Mapping[str, Any] | None,
    ) -> dict[str, Any] | None:
        if tool_choice is None:
            return None
        if isinstance(tool_choice, str):
            mode_map = {"none": "NONE", "auto": "AUTO", "required": "ANY", "any": "ANY"}
            mapped = mode_map.get(tool_choice.strip().lower())
            if mapped:
                return {"functionCallingConfig": {"mode": mapped}}
            return None
        if isinstance(tool_choice, Mapping):
            fn_raw = tool_choice.get("function")
            fn = fn_raw if isinstance(fn_raw, Mapping) else tool_choice
            name = str(fn.get("name") or "").strip()
            if name:
                return {
                    "functionCallingConfig": {
                        "mode": "ANY",
                        "allowedFunctionNames": [name],
                    }
                }
        return None


    def _build_gemini_payload(
        self,
        messages: Sequence[Mapping[str, Any]],
        *,
        system_prompt: str | None,
        temperature: float,
        max_tokens: int | None,
        tools: Sequence[Mapping[str, Any]],
        tool_choice: str | Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        """Translate canonical chat messages & tools into a Gemini generateContent payload."""
        system_parts: list[str] = []
        clean_system = (system_prompt or "").strip()
        if clean_system:
            system_parts.append(clean_system)

        contents: list[dict[str, Any]] = []

        def _append_turn(gemini_role: str, parts: list[dict[str, Any]]) -> None:
            if not parts:
                return
            if contents and contents[-1]["role"] == gemini_role:
                contents[-1]["parts"].extend(parts)
            else:
                contents.append({"role": gemini_role, "parts": parts})

        for msg in messages:
            role = str(msg.get("role") or "user").strip().lower()
            raw_content = msg.get("content")
            content_text = "" if raw_content is None else str(raw_content)

            if role == "system":
                stripped_sys = content_text.strip()
                if stripped_sys and stripped_sys not in system_parts:
                    system_parts.append(stripped_sys)
                continue

            if role in ("assistant", "model"):
                parts: list[dict[str, Any]] = []
                if content_text:
                    parts.append({"text": content_text})
                raw_tcs = msg.get("tool_calls")
                if (
                    isinstance(raw_tcs, Sequence)
                    and not isinstance(raw_tcs, (str, bytes))
                    and raw_tcs
                ):
                    for tc in raw_tcs:
                        if not isinstance(tc, Mapping):
                            continue
                        fn_raw = tc.get("function")
                        fn = fn_raw if isinstance(fn_raw, Mapping) else tc
                        name = str(fn.get("name") or "").strip()
                        if not name:
                            continue
                        raw_args = fn.get("arguments")
                        args_dict: dict[str, Any] = {}
                        if isinstance(raw_args, Mapping):
                            args_dict = dict(raw_args)
                        elif isinstance(raw_args, str):
                            stripped_args = raw_args.strip()
                            if stripped_args:
                                try:
                                    parsed_args = json.loads(stripped_args)
                                    if isinstance(parsed_args, Mapping):
                                        args_dict = dict(parsed_args)
                                except ValueError:
                                    args_dict = {}
                        fc_part: dict[str, Any] = {
                            "functionCall": {"name": name, "args": args_dict}
                        }
                        sig = tc.get("thoughtSignature") or tc.get("thought_signature")
                        if isinstance(sig, str) and sig:
                            fc_part["thoughtSignature"] = sig
                        parts.append(fc_part)
                _append_turn("model", parts)
                continue

            if role == "tool":
                tool_name = str(msg.get("name") or msg.get("tool_name") or "tool").strip() or "tool"
                resp_obj: dict[str, Any]
                stripped_content = content_text.strip()
                if stripped_content:
                    try:
                        parsed_val = json.loads(stripped_content)
                        if isinstance(parsed_val, Mapping):
                            resp_obj = dict(parsed_val)
                        else:
                            resp_obj = {"result": parsed_val}
                    except ValueError:
                        resp_obj = {"result": content_text}
                else:
                    resp_obj = {"result": ""}
                _append_turn(
                    "user",
                    [{"functionResponse": {"name": tool_name, "response": resp_obj}}],
                )
                continue

            # Default: user message
            _append_turn("user", [{"text": content_text}])

        generation_config: dict[str, Any] = {"temperature": temperature}
        if max_tokens is not None:
            generation_config["maxOutputTokens"] = max_tokens

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": generation_config,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if tools:
            gemini_tools = self._build_gemini_tools(tools)
            if gemini_tools:
                payload["tools"] = gemini_tools
                tool_cfg = self._build_gemini_tool_config(tool_choice)
                if tool_cfg is not None:
                    payload["toolConfig"] = tool_cfg
        return payload


    @staticmethod
    def _extract_gemini_parts(
        candidate: Mapping[str, Any],
        *,
        start_call_idx: int = 1,
        thought_chunks_out: list[str] | None = None,
    ) -> tuple[str, list[dict[str, Any]]]:
        """Extract visible text and normalized tool calls from a Gemini candidate."""
        content_obj = candidate.get("content")
        if not isinstance(content_obj, Mapping):
            return "", []
        parts = content_obj.get("parts")
        if not isinstance(parts, Sequence) or isinstance(parts, (str, bytes)):
            return "", []

        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        call_idx = start_call_idx
        for part in parts:
            if not isinstance(part, Mapping):
                continue
            if part.get("thought") is True:
                thought_txt = part.get("text")
                if thought_chunks_out is not None and isinstance(thought_txt, str) and thought_txt:
                    thought_chunks_out.append(thought_txt)
                continue
            text_val = part.get("text")
            if isinstance(text_val, str) and text_val:
                text_chunks.append(text_val)
            fc = part.get("functionCall")
            if isinstance(fc, Mapping):
                name = str(fc.get("name") or "").strip()
                if not name:
                    continue
                raw_args = fc.get("args")
                if isinstance(raw_args, Mapping):
                    args_str = json.dumps(dict(raw_args), ensure_ascii=False, default=str)
                elif raw_args is None:
                    args_str = "{}"
                else:
                    args_str = json.dumps(raw_args, ensure_ascii=False, default=str)
                tc_entry: dict[str, Any] = {
                    "id": f"call_{call_idx}",
                    "type": "function",
                    "function": {"name": name, "arguments": args_str},
                }
                sig = part.get("thoughtSignature")
                if isinstance(sig, str) and sig:
                    tc_entry["thoughtSignature"] = sig
                tool_calls.append(tc_entry)
                call_idx += 1
        return "".join(text_chunks), tool_calls
