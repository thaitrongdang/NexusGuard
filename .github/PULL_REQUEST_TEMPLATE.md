## Summary
- What this PR delivers and why (reference vertical slice / spec section).

## Changes Made
- List key files and logical changes.

## Verification
- [ ] `pytest -v` passes with zero skipped tests
- [ ] `ruff check app tests` passes cleanly
- [ ] Manual / E2E smoke test verified against API Contract v1

## Security & Privacy Checklist
- [ ] Zero PII (`owner_name`, raw account numbers, CCCD) leaks into `Token64`, `DAG`, `SIMO`, or `ISO 20022` payloads
- [ ] All external inputs validated at API boundaries via Pydantic v2
- [ ] Unified `APIError` envelope returned on all 4xx/5xx responses (no stack traces exposed)
- [ ] No hardcoded production secrets or keys committed
