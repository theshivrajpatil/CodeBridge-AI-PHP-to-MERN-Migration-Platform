from pathlib import Path
import os
import tempfile
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def workspace_dir(environ=None, project_root: Path = PROJECT_ROOT) -> Path:
    """Where reports and approval records are written.

    * CODEBRIDGE_WORKSPACE overrides everything (useful for containers).
    * On Vercel the project directory is read-only and only the system temp directory is writable (and ephemeral),
      so the workspace moves there.
    * Otherwise it is ``<project>/workspace`` as before.
    """
    env = os.environ if environ is None else environ
    override = env.get("CODEBRIDGE_WORKSPACE")
    if override:
        return Path(override).expanduser()
    if env.get("VERCEL"):
        return Path(tempfile.gettempdir()) / "codebridge-workspace"
    return project_root / "workspace"


WORKSPACE = workspace_dir()
WORKSPACE.mkdir(parents=True, exist_ok=True)
DEFAULT_MODEL = os.getenv("CODEBRIDGE_MODEL", "qwen2.5-coder:3b")
DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
MAX_FILE_BYTES = 256_000
MAX_FILES = 20_000
SKIP_DIRS = {".git", ".svn", ".hg", "node_modules", "vendor", "dist", "build", ".next", ".venv", "venv", "__pycache__", "coverage", "storage", "cache", "logs", "tmp"}
