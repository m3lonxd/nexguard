## Summary

<!-- Briefly describe what this PR changes and why. -->

Fixes #

## Verification

<!-- Paste the pytest output and summarize offline/template checks. -->

```bash
.venv/bin/python -m pytest -q
```

## Checklist

- [ ] I have starred this repository (required by [`.github/workflows/star-check.yml`](.github/workflows/star-check.yml))
- [ ] Changes target `main` and stay focused on a single issue or improvement
- [ ] `pytest -q` passes 100% offline with no external network requests or host state side effects
- [ ] Templates and SVGs contain no inline `<script>` tags, `style=` attributes, or external CDNs (strict CSP preserved)
