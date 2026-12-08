# Conventions
- Comments are long and explanatory and carry dates (e.g. `(2026-12-09)`). Older code is often in Russian; new comments in English are fine. Keep the "why", including security rationale for rights.
- Kernel-facing code in servers sits behind a seam trait (e.g. `KernelSeam`, `KernelTransport`, `SharedMemory`). The real adapter is in `transport.rs`/`real.rs`; host-test fakes are in `#[cfg(test)]` modules. New seam methods get a default `Err` so fakes keep compiling, and callers fall back.
- Limits are derived from budgets or sizes, not hardcoded. Growable tables use `libnomad::grow::GrowTable` (MEM_ANON pages).
- Errors on IPC paths become wire statuses (`FS_E_*`, etc.). No panics in servers.
- Commit messages: a subject line plus a body explaining why. End with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
