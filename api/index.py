"""Vercel serverless entry point.

Vercel looks for an ASGI application named ``app`` in ``api/index.py``. All routes are rewritten to this function by
``vercel.json``; the FastAPI app itself serves the web interface and the JSON API. On Vercel the application runs in
public demo mode automatically (see ``app/demo_mode.py``).
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from app.main import app  # noqa: E402,F401  (re-exported for Vercel)
