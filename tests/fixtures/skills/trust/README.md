# Skill trust fixtures

Used by `crates/intelligence` skill trust tests. `malicious-update` adds scripts and
permission claims against a previously pinned `clean-skill`. `credential-skill`
embeds a canary secret that must not appear in trust findings. Scripts must not run.
