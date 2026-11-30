Leo: "and ofc trying out the actual user flows as well esp productionized with freestyle"

Staging journey run 46375458646 on feat-cmux-next failed to compile `acpmux` (`harness()` missing; #69482 has since fixed it on the base). The steps after it then each failed with `bun: command not found`, so the run looked like three script failures instead of one build failure:

- Bun is set up *after* "Build this pull request's Linux cmux-tui", so it was skipped when the build failed.
- "Headless start-chat", "Usage readback" and "AutoCloud readiness" run on `!cancelled()`, so they ran anyway, with no CLI and no Bun.

Those three steps now use `!cancelled() && steps.build-cmux-tui.outcome == 'success'`. They still run after a red journey step, which is what `!cancelled()` was for, but a build failure now shows as the only red.

Tests: `tests/test_ci_staging_journey_builds_bounded.py`, `test_ci_cloud_journey_prod_preclaim_login.py` and `test_ci_relay_journey_build_cache.py` pass (6 passed), and the YAML parses.

## Changelog

- None (CI only).

🤖 Generated with [Claude Code](https://claude.com/claude-code)
