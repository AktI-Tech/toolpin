"""Optional OpenTelemetry export. Off by default and offline-safe.

toolpin keeps its hash-chained JSONL audit log as the record of what happened. Telemetry is
an extra view for teams that already collect traces:

* `--otel file --otel-file spans.jsonl` writes one JSON object per span. No extra package is
  needed and nothing leaves the machine.
* `--otel otlp` uses the OpenTelemetry SDK (`pip install 'toolpin[otel]'`) and sends
  spans with the OTLP/HTTP exporter. It only connects to the endpoint you configure
  (OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT); without one it refuses
  to start rather than guess.

Spans follow the OpenTelemetry semantic conventions for MCP (status: Development): one CLIENT
span per request toolpin forwards to the server or answers itself, named
"{mcp.method.name} {target}", with mcp.method.name, mcp.protocol.version, jsonrpc.request.id,
gen_ai.operation.name / gen_ai.tool.name for tool calls, network.transport "pipe", plus
toolpin.* attributes for the security decision. Tool arguments and results are never
recorded. Trace context travels in params._meta (traceparent / tracestate), as the MCP spec
and SEP-414 describe: toolpin continues the client's trace and passes its own span on to the
server. Telemetry errors never affect the relay.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any

TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
MODES = ("off", "file", "otlp")


def parse_traceparent(value: Any) -> tuple[str, str, str] | None:
    if not isinstance(value, str):
        return None
    m = TRACEPARENT.match(value.strip())
    if not m or m.group(1) == "0" * 32 or m.group(2) == "0" * 16:
        return None
    return m.group(1), m.group(2), m.group(3)


def span_name(method: str, params: Any) -> str:
    target = None
    if isinstance(params, dict) and method in ("tools/call", "prompts/get"):
        target = params.get("name")
    return f"{method} {target}" if isinstance(target, str) and target else method


def base_attributes(method: str, params: Any, rid: Any, protocol: str | None) -> dict:
    attrs: dict[str, Any] = {
        "mcp.method.name": method,
        "jsonrpc.request.id": str(rid),
        "network.transport": "pipe",
    }
    if protocol:
        attrs["mcp.protocol.version"] = protocol
    if isinstance(params, dict):
        if method == "tools/call" and isinstance(params.get("name"), str):
            attrs["gen_ai.operation.name"] = "execute_tool"
            attrs["gen_ai.tool.name"] = params["name"]
        elif method == "prompts/get" and isinstance(params.get("name"), str):
            attrs["gen_ai.prompt.name"] = params["name"]
        elif method == "resources/read" and isinstance(params.get("uri"), str):
            attrs["mcp.resource.uri"] = params["uri"]
    return attrs


class Span:
    __slots__ = ("attributes", "name", "parent_span_id", "span_id", "start_ns", "trace_id")

    def __init__(self, name: str, trace_id: str, parent: str | None, attributes: dict) -> None:
        self.name = name
        self.trace_id = trace_id
        self.span_id = secrets.token_hex(8)
        self.parent_span_id = parent
        self.start_ns = time.time_ns()
        self.attributes = attributes

    def traceparent(self) -> str:
        return f"00-{self.trace_id}-{self.span_id}-01"


class Telemetry:
    """No-op base class; also the default."""

    enabled = False

    def start(self, method: str, params: Any, rid: Any, protocol: str | None) -> Span | None:
        return None

    def end(
        self,
        span: Span | None,
        *,
        decision: str | None = None,
        error_code: int | None = None,
        flagged: bool = False,
        rules: list[str] | None = None,
    ) -> None:
        return None

    def shutdown(self) -> None:
        return None


class _Recorder(Telemetry):
    enabled = True

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id

    def start(self, method: str, params: Any, rid: Any, protocol: str | None) -> Span | None:
        try:
            meta = params.get("_meta") if isinstance(params, dict) else None
            parent = parse_traceparent(meta.get("traceparent")) if isinstance(meta, dict) else None
            trace_id = parent[0] if parent else secrets.token_hex(16)
            attrs = base_attributes(method, params, rid, protocol)
            attrs["mcp.session.id"] = self.session_id
            return Span(span_name(method, params), trace_id, parent[1] if parent else None, attrs)
        except Exception:  # telemetry must never break the relay
            return None

    def end(
        self,
        span: Span | None,
        *,
        decision: str | None = None,
        error_code: int | None = None,
        flagged: bool = False,
        rules: list[str] | None = None,
    ) -> None:
        if span is None:
            return
        try:
            attrs = dict(span.attributes)
            if decision:
                attrs["toolpin.decision"] = decision
            attrs["toolpin.flagged"] = bool(flagged)
            if rules:
                attrs["toolpin.rules"] = sorted(set(rules))
            if error_code is not None:
                attrs["error.type"] = str(error_code)
            self.emit(span, attrs, time.time_ns(), error_code is not None)
        except Exception:
            return

    def emit(self, span: Span, attrs: dict, end_ns: int, error: bool) -> None:
        raise NotImplementedError


class FileTelemetry(_Recorder):
    """Writes spans as JSON lines (schemas/otel-span.v1.schema.json). Offline."""

    def __init__(self, path: str | Path, session_id: str) -> None:
        super().__init__(session_id)
        self.path = Path(path)
        self._lock = threading.Lock()

    def emit(self, span: Span, attrs: dict, end_ns: int, error: bool) -> None:
        rec = {
            "name": span.name,
            "kind": "CLIENT",
            "traceId": span.trace_id,
            "spanId": span.span_id,
            "parentSpanId": span.parent_span_id,
            "startTimeUnixNano": span.start_ns,
            "endTimeUnixNano": end_ns,
            "status": "ERROR" if error else "UNSET",
            "attributes": attrs,
            "resource": {"service.name": "toolpin"},
        }
        line = json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)


class SdkTelemetry(_Recorder):
    """Exports through the OpenTelemetry SDK. The tracer provider is passed in (tests use an
    in-memory exporter) or built for OTLP/HTTP by from_config."""

    def __init__(self, provider: Any, session_id: str, meter_provider: Any = None) -> None:
        super().__init__(session_id)
        from opentelemetry import trace

        self.provider = provider
        self.tracer = provider.get_tracer("toolpin")
        self._trace = trace
        self.duration = None
        if meter_provider is not None:
            self.duration = meter_provider.get_meter("toolpin").create_histogram(
                "mcp.client.operation.duration", unit="s"
            )

    def emit(self, span: Span, attrs: dict, end_ns: int, error: bool) -> None:
        from opentelemetry.trace import (
            NonRecordingSpan,
            SpanContext,
            SpanKind,
            Status,
            StatusCode,
            TraceFlags,
        )

        ctx = None
        if span.parent_span_id:
            parent = SpanContext(
                trace_id=int(span.trace_id, 16),
                span_id=int(span.parent_span_id, 16),
                is_remote=True,
                trace_flags=TraceFlags(1),
            )
            ctx = self._trace.set_span_in_context(NonRecordingSpan(parent))
        s = self.tracer.start_span(
            span.name,
            context=ctx,
            kind=SpanKind.CLIENT,
            attributes={k: v for k, v in attrs.items() if v is not None},
            start_time=span.start_ns,
        )
        if error:
            s.set_status(Status(StatusCode.ERROR))
        s.end(end_time=end_ns)
        if self.duration is not None:
            self.duration.record(
                (end_ns - span.start_ns) / 1e9,
                {k: attrs[k] for k in ("mcp.method.name", "gen_ai.tool.name") if k in attrs},
            )

    def shutdown(self) -> None:
        try:
            self.provider.shutdown()
        except Exception:
            return


def from_config(mode: str | None, path: str | None, session_id: str) -> Telemetry:
    """Build the exporter for --otel / TOOLPIN_OTEL. Raises ValueError on bad settings."""
    mode = (mode or os.environ.get("TOOLPIN_OTEL") or "off").strip().lower()
    if mode not in MODES:
        raise ValueError(f"--otel must be one of {MODES}")
    if mode == "off":
        return Telemetry()
    if mode == "file":
        path = path or os.environ.get("TOOLPIN_OTEL_FILE")
        if not path:
            raise ValueError("--otel file needs --otel-file PATH (or TOOLPIN_OTEL_FILE)")
        return FileTelemetry(path, session_id)
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT") or os.environ.get(
        "OTEL_EXPORTER_OTLP_ENDPOINT"
    )
    if not endpoint:
        raise ValueError(
            "--otel otlp needs OTEL_EXPORTER_OTLP_ENDPOINT; toolpin never picks an endpoint"
        )
    try:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor
    except ImportError as exc:
        raise ValueError(
            "--otel otlp needs the optional packages: pip install 'toolpin[otel]'"
        ) from exc
    provider = TracerProvider(resource=Resource.create({"service.name": "toolpin"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    print(f"[toolpin] OpenTelemetry: exporting spans to {endpoint}", file=sys.stderr)
    return SdkTelemetry(provider, session_id)
