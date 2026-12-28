---
name: register-field-layout-audit
description: Audit normalized digital register specifications for overlapping bit fields, missing coverage, reserved-mask conflicts and reset-value representation. Use for offline register documentation and design-interface reviews, not address decoding or device access.
---

# Register field layout audit

Use authorized static register specifications only. Read [the manifest format](references/manifest.md); convert any inclusive source ranges to explicit lsb and width, preserving the original indexing convention. Do not guess missing resets or masks; use null. Field reset values are unshifted. Run `python3 .agents/skills/register-field-layout-audit/scripts/audit.py MANIFEST.json` from the relevant project root, or use the installed script path.

Explain exact findings, masks, reset comparisons and uncovered bits. Exit 0 means no declared violation, not completeness unless explicitly required. Exit 1 means findings; exit 2 means invalid input. Keep source unchanged unless the user asks for an edit. No device access, RTL execution, network, actual access enforcement or physical reset proof.
