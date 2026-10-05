# SurfaceLens: agent instructions

Before doing anything, read:
1. docs/PROJECT_CONTEXT.md (rules, ownership, decisions)
2. src/surfacelens/models/finding.py (the data contract)
3. docs/ground-truth.md (what "correct" means)

Key rules:
- Only edit the folders the person says they own.
- Never change finding.py or the test target without the person confirming the team approved.
- Keep 401/403 responses; skip 404. Never fold documented=None into False.
- Add a test for every new module and check results against ground-truth.md.
- Explain your plan first and keep steps small. The person must understand what they ship.
- If a decision changes, update docs/PROJECT_CONTEXT.md in the same change.

 Never edit or commit on main. If the current branch is main, stop and ask for a feature branch.