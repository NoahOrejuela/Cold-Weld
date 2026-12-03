"""Talk to any OpenAI-compatible server (vLLM, llama.cpp, SGLang, Ollama). Standard library only.

Quantized local models vary in tool-calling reliability, so there are two modes and the operator picks
one (COLD_WELD_NATIVE_TOOLS): the server's native tool_calls, or a plain-text protocol of fenced JSON.
Neither mode guesses at the other's format. Reasoning blocks are stripped and trailing commas forgiven.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field


@dataclass
class Call:
    id: str
    name: str
    args: dict
    error: str = ""  # set when the model's call could not be parsed


@dataclass
class Reply:
    text: str
    calls: list[Call] = field(default_factory=list)
    native: bool = False  # True: calls came through the server's tool_calls field
    tokens: int = 0
    truncated: bool = False  # the server stopped at max_tokens; with a reasoning model this is usually why a reply is empty
    reasoning: str = ""  # the model's thinking, kept for the record and sent back to the server
    reasoning_key: str = ""  # the message field it came in, e.g. reasoning_content; empty if it came inline in <think>


_THINK = re.compile(r"<think>.*?</think>", re.S)
_FENCE = re.compile(r"```(?:json|tool_call|tool)?\s*(\{.*?\})\s*```", re.S)


def thinking(text: str) -> str:
    """The reasoning inside <think> blocks (closed, or cut off), for the record."""
    parts = [m.group(1) for m in re.finditer(r"<think>(.*?)(?:</think>|$)", text, re.S)]
    if not parts and "</think>" in text:
        parts = [text.rsplit("</think>", 1)[0]]
    return "\n".join(p.strip() for p in parts).strip()


def strip_think(text: str) -> str:
    """Drop reasoning. Handles <think>...</think>, an unclosed block (cut off by max_tokens, which hides what
    follows it), and a bare </think> (templates that put the opening tag in the prompt, as DeepSeek-R1 distills do)."""
    text = _THINK.sub("", text)
    if "<think>" in text:
        text = text.split("<think>")[0]
    elif "</think>" in text:
        text = text.rsplit("</think>", 1)[1]
    return text.strip()


def loads(s):
    """json.loads that also forgives trailing commas, a common quantized-model slip."""
    if isinstance(s, dict):
        return s
    try:
        return json.loads(s)
    except ValueError:
        return json.loads(re.sub(r",\s*([}\]])", r"\1", s))


def native_calls(msg: dict) -> list[Call]:
    """Tool calls from the server's tool_calls field. A malformed entry becomes a Call carrying an error."""
    raw = msg.get("tool_calls")
    out = []
    for i, tc in enumerate(raw if isinstance(raw, list) else []):
        fn = tc.get("function") if isinstance(tc, dict) else None
        if not isinstance(fn, dict):
            out.append(Call(f"call{i}", "", {}, "the tool call was malformed"))
            continue
        cid = str(tc.get("id") or f"call{i}")
        name = fn.get("name") if isinstance(fn.get("name"), str) else ""
        try:
            args = fn.get("arguments")
            if args in (None, ""):
                args = {}
            elif not isinstance(args, (str, dict)):
                raise ValueError("arguments must be a JSON object")
            args = loads(args)
            if not isinstance(args, dict):
                raise ValueError("arguments must be a JSON object")
        except (ValueError, TypeError) as exc:
            out.append(Call(cid, name, {}, f"arguments are not valid JSON ({exc})"))
            continue
        out.append(Call(cid, name, args))
    return out


_MARKUP = re.compile(r"<tool_call>\s*([^\s<]+)\s*(.*?)</tool_call>", re.S)
_MARKUP_ARG = re.compile(r"<arg_key>(.*?)</arg_key>\s*<arg_value>(.*?)</arg_value>", re.S)


def markup_calls(text: str) -> tuple[list[Call], str]:
    """GLM's own call format, <tool_call>name<arg_key>k</arg_key><arg_value>v</arg_value></tool_call>, which reaches
    us as text when the server has no GLM tool parser. Returns the calls and the text without them. Values stay
    strings (tools convert them by their declared type) unless they are a JSON object or list."""
    calls = []
    for i, m in enumerate(_MARKUP.finditer(text)):
        args = {}
        for k, v in _MARKUP_ARG.findall(m.group(2)):
            v = v.strip()
            if v[:1] in "{[":
                try:
                    v = json.loads(v)
                except ValueError:
                    pass
            args[k.strip()] = v
        calls.append(Call(f"glm{i}", m.group(1), args))
    return calls, _MARKUP.sub("", text).strip()


def text_calls(text: str) -> list[Call]:
    """Calls written as fenced JSON: {"tool": "name", "args": {...}}. A block without "tool" is report content."""
    out = []
    for i, m in enumerate(_FENCE.finditer(text)):
        try:
            obj = loads(m.group(1))
            args = obj.get("args", {})
        except (ValueError, AttributeError) as exc:
            out.append(Call(f"text{i}", "", {}, f"tool call is not valid JSON ({exc})"))
            continue
        if obj.get("tool") and isinstance(args, dict):
            out.append(Call(f"text{i}", str(obj["tool"]), args))
    return out


def _text_protocol(messages: list[dict], tools: list[dict]) -> list[dict]:
    """Describe the tools in the system message, for models without native tool calling."""
    lines = [
        f"- {t['function']['name']}: {t['function']['description']} "
        f"args={json.dumps(t['function']['parameters']['properties'])}"
        for t in tools
    ]
    rules = (
        "To use a tool, reply with ONLY one fenced json block, for example:\n"
        '```json\n{"tool": "<name>", "args": {"<arg>": "<value>"}}\n```\n'
        "One call per reply. When you are done, reply in plain text with no tool block.\n"
        "Tools:\n" + "\n".join(lines)
    )
    return [
        {**m, "content": m["content"] + "\n\n" + rules} if m["role"] == "system" else m
        for m in messages
    ]


@dataclass
class Model:
    base_url: str
    name: str
    api_key: str = "none"
    temperature: float = 0.2
    max_tokens: int = 4096
    timeout: int = 600
    native_tools: bool = True  # False: use the plain-text tool protocol
    context_chars: int = 48_000  # conversation kept in view: about 3.5 characters per token of real context
    retry_sleep: float = 1.0
    extra: dict = field(default_factory=dict)  # provider fields added to every request, e.g. GLM's "thinking"

    def __post_init__(self):
        if not self.base_url.startswith(("http://", "https://")):
            raise ValueError(f"COLD_WELD_BASE_URL must start with http:// or https://, got '{self.base_url[:40]}'")

    @classmethod
    def from_env(cls, prefix: str = "COLD_WELD", fallback: str | None = None) -> "Model":
        """COLD_WELD_BASE_URL, _MODEL, _API_KEY, _NATIVE_TOOLS (0 or 1), _MAX_TOKENS, _TEMPERATURE, _TIMEOUT,
        _CONTEXT_CHARS, _EXTRA_BODY (a JSON object added to every request). `fallback` names a second prefix that
        fills gaps. `cold-weld doctor` measures good values."""

        def get(key: str, default: str = "") -> str:
            return os.environ.get(f"{prefix}_{key}") or (
                os.environ.get(f"{fallback}_{key}", default) if fallback else default
            )

        def number(key: str, default: str, kind):
            try:
                return kind(get(key, default))
            except ValueError:
                raise ValueError(f"{prefix}_{key} must be a number, got '{get(key)}'") from None

        try:
            extra = json.loads(get("EXTRA_BODY") or "{}")
        except ValueError as exc:
            raise ValueError(f"{prefix}_EXTRA_BODY is not valid JSON: {exc}") from None
        if not isinstance(extra, dict):
            raise ValueError(f"{prefix}_EXTRA_BODY must be a JSON object, such as {{\"thinking\": {{\"type\": \"enabled\"}}}}")
        return cls(
            base_url=get("BASE_URL", "http://localhost:8000/v1"),
            name=get("MODEL"),
            api_key=get("API_KEY", "none"),
            native_tools=get("NATIVE_TOOLS", "1") != "0",
            max_tokens=number("MAX_TOKENS", "4096", int),
            temperature=number("TEMPERATURE", "0.2", float),
            timeout=number("TIMEOUT", "600", int),
            context_chars=number("CONTEXT_CHARS", "48000", int),
            extra=extra,
        )

    def chat(self, messages: list[dict], tools: list[dict] | None = None) -> Reply:
        tools = tools or []
        payload = {
            **self.extra,  # first, so it cannot replace the model, messages or tools
            "model": self.name,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        if tools and self.native_tools:
            payload.update(messages=messages, tools=tools)
        else:
            payload["messages"] = _text_protocol(messages, tools) if tools else messages
        data = self._post(payload)
        choices = data.get("choices") if isinstance(data, dict) else None
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            err = data.get("error") if isinstance(data, dict) else None
            detail = err.get("message") if isinstance(err, dict) else err
            raise RuntimeError(f"the model server returned no reply{': ' + str(detail)[:300] if detail else ''}")
        msg = choices[0].get("message")
        if not isinstance(msg, dict):
            raise RuntimeError("the model server returned a reply without a message")
        content = msg.get("content")
        if isinstance(content, list):  # content delivered as a list of parts
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict) and isinstance(p.get("text"), str))
        content = content if isinstance(content, str) else ""
        text = strip_think(content)
        key = next((k for k in ("reasoning_content", "reasoning") if isinstance(msg.get(k), str) and msg[k].strip()), "")
        reasoning = msg[key].strip() if key else thinking(content)
        calls = (native_calls(msg) if self.native_tools else text_calls(text)) if tools else []
        if tools and not calls and "<tool_call>" in text:  # GLM served without its tool parser
            calls, rest = markup_calls(text)
            text = rest if self.native_tools else text  # text mode keeps what it said, to show it back
        native = bool(calls) and self.native_tools
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        tokens = usage.get("total_tokens")
        return Reply(text, calls, native, tokens if isinstance(tokens, int) else 0,
                     truncated=choices[0].get("finish_reason") == "length", reasoning=reasoning, reasoning_key=key)

    def _post(self, payload: dict) -> dict:
        req = urllib.request.Request(
            self.base_url.rstrip("/") + "/chat/completions",
            json.dumps(payload).encode(),
            {"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    body = r.read()
            except urllib.error.HTTPError as exc:
                if exc.code < 500 and exc.code != 429:
                    raise RuntimeError(f"model server said {exc.code}: {exc.read()[:300]!r}") from None
            except (urllib.error.URLError, OSError, http.client.HTTPException):  # timeouts, resets, cut-off bodies
                pass
            else:
                try:
                    return json.loads(body)
                except ValueError:  # a proxy's HTML page, a half-started server: a model failure, not a crash
                    raise RuntimeError(f"the model server's reply is not JSON: {body[:200]!r}") from None
            time.sleep(self.retry_sleep * 2**attempt)
        raise RuntimeError(f"model server at {self.base_url} did not answer after 3 tries")
