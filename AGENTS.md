# AGENTS.md

## Purpose

This repository ships one standalone Hermes Skill for persistent, site-isolated browser authentication profiles.

## Security invariants

- Never read, print, fixture, commit, or upload real cookie values, tokens, browser profiles, account identifiers, or credential paths.
- Tests must remain offline and use temporary directories plus synthetic non-credential fixtures.
- CDP must bind to loopback with an ephemeral port; never add wildcard remote origins.
- Preserve DNS label-boundary filtering, HttpOnly cookies, atomic mode-0600 output, browser-finally cleanup, and truthful external verification gates.
- One profile belongs to one site/account. Do not add cross-site credential aggregation.
- Do not claim login or entitlement from cookie-name presence alone.

## Change contract

- Use TDD for helper behavior and security regressions.
- Keep README as a human overview; operational instructions live in SKILL.md.
- Run the full offline test suite, py_compile, frontmatter validation, secret-pattern scanning, and whitespace checks before completion.
- Do not commit or push without explicit user authorization.
