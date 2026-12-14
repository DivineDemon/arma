# Skill discovery fixtures

Trees used by `crates/intelligence` skill discovery tests. Discovery must read
`SKILL.md` and JSON manifests only. The `local-plugin/.../scripts/would-fail.sh`
script exits non-zero and writes a flag if executed; a passing discovery run
leaves that flag absent.
