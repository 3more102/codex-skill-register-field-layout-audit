# Register Field Layout Audit — Codex skill

Offline audit of static digital register bit-field specifications: overlap, out-of-range fields, declared reserved-mask consistency, exact reset-value representation, and uncovered gaps.

Copy the skill directory `.agents/skills/register-field-layout-audit` into the matching project path and invoke `$register-field-layout-audit` in Codex. See [official skill docs](https://learn.chatgpt.com/docs/build-skills). Python 3.9+ standard library only.

```sh
python3 .agents/skills/register-field-layout-audit/scripts/audit.py examples/clean.json
python3 .agents/skills/register-field-layout-audit/scripts/audit.py examples/conflicts.json
python3 -m unittest discover -s tests -v
```

Exit 0 pass (declared checks only), 1 findings, 2 invalid input. Unknown resets/masks and gaps are not silently guessed. See [manifest contract](.agents/skills/register-field-layout-audit/references/manifest.md). Synthetic examples only. No live Codex invocation, device access or RTL/hardware verification.
