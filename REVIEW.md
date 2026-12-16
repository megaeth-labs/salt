# Code Review Guidelines

Supplements the centralized `claude-pr-review` baseline with rules specific to `salt` (defer to the baseline otherwise; these rules win on conflict):

- **Non-tautological codec round-trips:** Hand-rolled `(de)serializers` and codecs need end-to-end tests with representative data and malformed-input rejection; flag assertions that hold by construction (e.g. `keys.len() == levels.len()`) and pass even on a broken encoder.
- **No dead configuration knobs:** Every key added to a config or manifest format must be actively honored in code (not silently ignored); either wire it up or remove it.
- **Stock macOS bash 3.2 in shell snippets:** Shell scripts and documented shell commands must work on bash 3.2 — no bash ≥ 4 features (e.g. `mapfile`, `declare -A`), and guard possibly-empty array expansions under `set -u` with `${arr[@]+"${arr[@]}"}`.
