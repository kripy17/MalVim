# Project State

**Current Milestone**: v1.2 Air-Gapped Standalone Production & Packaging  
**Current Phase**: Phase 13 (Offline Standalone Gateway & Air-Gap Packaging)  
**Status**: Milestone v1.2 Executed & Verified ✓  
**Last Updated**: 2026-11-09  

## Summary
- **Milestone v1.1 (Clean-Room ANY.RUN Parity)**: Archived with 100% requirements verified, 181/181 backend tests passing, and 24/24 UI audit score.
- **Milestone v1.2 (Air-Gapped Standalone Production & Packaging)**:
  - **Self-Hosted Web Fonts (PROD-01)**: Fully bundled `@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-mono`, and `@fontsource/jetbrains-mono`. Purged all external `fonts.googleapis.com` and `fonts.gstatic.com` CDN dependencies from `frontend/index.html`.
  - **Single-Port FastAPI Production Serving (PROD-02)**: Mounted `/assets` StaticFiles and added `/{full_path:path}` client-side SPA fallback route in `backend/app/main.py`. Both backend API (`/api/v1/*`, `/health`, `/docs`) and frontend SPA (`/`, `/vault`, `/sandbox`, `/report`, `/tools/cyberchef`) now operate on unified port 8000.
  - **Standalone Production Launcher (PROD-03)**: Added `--prod` argument to `scripts/dev.sh` to trigger automated frontend Vite build and launch the single-port air-gapped Uvicorn gateway directly.
  - **Verification Gate**:
    - `grep -rni "fonts.googleapis.com" frontend/` -> 0 occurrences.
    - `npm --prefix frontend run build` -> compiles with 0 errors.
    - `pytest backend/tests/` -> 181/181 tests passed.
    - Single-port endpoint verification (`/`, `/vault`, `/health`, `/api/v1/sessions`) -> 100% verified.
