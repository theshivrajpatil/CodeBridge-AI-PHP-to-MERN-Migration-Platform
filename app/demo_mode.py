"""Public demo mode: the safety policy for hosting CodeBridge AI on a public URL (for example Vercel).

CodeBridge AI is a local-first tool. Run as a public website it must not let anonymous visitors scan the server's
filesystem, make the server send HTTP requests, spend model API credits, record approvals or generate files.
Demo mode removes those capabilities and lets visitors explore ONE bundled example project, read-only.

Demo mode is ON when ``CODEBRIDGE_PUBLIC_DEMO`` is 1/true/yes, and automatically on Vercel (``VERCEL`` is set there),
so a deployment can never accidentally expose the full local-tool surface. It cannot be switched off on Vercel.
This module is pure Python so the policy is fully unit-testable without a web framework.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from app.config import PROJECT_ROOT

# Only these bundled example projects may be scanned in demo mode (paths relative to the project root).
# Keep this to ONE entry: analysis state is process-wide, so two examples would let visitors overwrite each other.
DEMO_EXAMPLES: tuple[str, ...] = ("examples/laravel_blog_fixture",)

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

GENERATION_DEMO_MESSAGE = (
    "Public demo: code generation is permanently disabled on this deployment. Generation writes files and needs two "
    "deliberate local switches (\"generation_enabled\": true in config/models.json and CODEBRIDGE_GENERATION_ENABLED=1) "
    "plus a fingerprint-bound human approval. Run CodeBridge locally to generate code for your own project."
)

# (HTTP method, path regex, reason shown to the visitor). Anything matching is refused with HTTP 403 in demo mode.
_BLOCKED: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("POST", re.compile(r"^/api/generate/?$"), GENERATION_DEMO_MESSAGE),
    ("POST", re.compile(r"^/api/parity/?$"),
     "Parity analysis is disabled in the public demo (it can read arbitrary target paths and call external URLs)."),
    ("POST", re.compile(r"^/api/migration-units/[^/]+/decision/?$"),
     "The public demo is read-only: review decisions are not recorded. Run CodeBridge locally to record approvals."),
    ("POST", re.compile(r"^/api/agent-system/(?:run|test-model|reload-model-config)/?$"),
     "Model and agent calls are disabled in the public demo."),
    ("GET", re.compile(r"^/api/agent-system/providers/?$"),
     "Model provider probing is disabled in the public demo."),
)


def is_public_demo(environ: dict | None = None) -> bool:
    env = os.environ if environ is None else environ
    return bool(env.get("VERCEL")) or str(env.get("CODEBRIDGE_PUBLIC_DEMO", "")).strip().lower() in {"1", "true", "yes", "on"}


def demo_block_reason(method: str, path: str) -> str | None:
    """Return the reason a request is refused in demo mode, or None when it is allowed."""
    for blocked_method, pattern, reason in _BLOCKED:
        if method.upper() == blocked_method and pattern.match(path):
            return reason
    return None


def allowed_roots(project_root: Path = PROJECT_ROOT) -> list[Path]:
    roots = []
    for relative in DEMO_EXAMPLES:
        candidate = (project_root / relative)
        if candidate.is_dir():
            roots.append(candidate.resolve())
    return roots


def resolve_demo_path(raw: str, project_root: Path = PROJECT_ROOT) -> Path:
    """Map a requested scan path onto a bundled example, or raise ValueError.

    Accepts the relative form (``examples/laravel_blog_fixture``) or the absolute path of the same directory.
    Everything else is refused with a message that does not reveal whether other paths exist on the server.
    """
    allowed = allowed_roots(project_root)
    refusal = ("The public demo can only scan its bundled example project. Use: " + ", ".join(DEMO_EXAMPLES) + ".")
    text = (raw or "").strip()
    if not text or "\x00" in text or len(text) > 500 or not allowed:
        raise ValueError(refusal)
    candidate = Path(text)
    if not candidate.is_absolute():
        candidate = project_root / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError(refusal)
    if resolved not in allowed:
        raise ValueError(refusal)
    return resolved


def default_example(project_root: Path = PROJECT_ROOT) -> Path:
    roots = allowed_roots(project_root)
    if not roots:
        raise FileNotFoundError("The bundled demo example is missing from this deployment.")
    return roots[0]


def deployment_info(environ: dict | None = None) -> dict:
    demo = is_public_demo(environ)
    return {"demo_mode": demo, "demo_examples": list(DEMO_EXAMPLES) if demo else []}
