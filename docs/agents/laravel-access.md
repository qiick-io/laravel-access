# Laravel Access repository rules

Read before changing package integration, public API, authorization, security checks or mutation tests.

Rules for this repo only, on top of the qiick standards above. Where they are
more specific, they win.

- Package namespace: `Qiick\Access\`. Auto-discovered provider:
  `Qiick\Access\Laravel\AccessServiceProvider`. Config publish tag:
  `access-config`.
- Binding design: knowledge `projects/qiick/packages/laravel-access-design.md`
  (2026-11-22). Public API names, `Gate::before` evaluation order, security
  checklist (AC1–AC12 / C7 / C29 / C30) and mutation targets are normative.
  Where the design is silent, mirror `qiick/laravel-http-basics` and
  `qiick/laravel-outbound`.
- No committed `composer.lock`. No Packagist publish and no tags from agents.
- Every change is a PR into `develop`. Use the maintainer's configured Git author identity.
- Mutation gate: every file in `src/` (test helpers in `src/Testing/`
  included) at per-class MSI ≥ 95, through `scripts/mutate-per-class.sh`;
  the design §11 + A7 targets are a subset. A file without executable code
  passes with no mutation. No `--covered-only`, no method-level
  `@pest-mutate-ignore`; a line-level ignore carries its equivalence reason.
