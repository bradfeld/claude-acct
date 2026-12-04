# claude-acct

Switch the Claude account every Claude Code session on this machine uses, in place. Everything is in `claude-acct.sh`; `claude-acct.test.sh` is its suite. Usage is in `README.md`.

## Workflow Profile

```yaml
workflow:
  base_branch: main
  direct_to_main: false
  quality_gates:
    - bash claude-acct.test.sh
  review:
    triage: true
    max_level: LIGHT
  ship:
    method: pr
    linear_status: "In Progress"
    deploy_hint: "gh pr create --base main; no deploy target, the PR merge completes the work"
  labels:
    auto_detect: false
```

`bash claude-acct.test.sh` runs the whole suite and exits non-zero on any failure (178 cases on 2026-12-04).

## Linear

No team of its own. Its tickets so far (DOM-1131, DOM-1142) are filed under DOM, since the tool changes how every Claude Code session on the machine runs.
