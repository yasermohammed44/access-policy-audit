# Access Policy Audit v2

**An offline audit tool that shows who gained risky access, which role granted it, and whether the change should block a release.** It analyzes fictional or local JSON snapshots. It never connects to a cloud account or changes permissions.

| Feature | What it tells you |
|---|---|
| Inheritance-aware audit | Resolves effective permissions across multi-level role graphs and rejects cycles |
| Explainable findings | Shows one shortest inheritance route per assigned role to a role that directly grants the permission |
| Baseline comparison | Separates new, resolved, and persisting findings from grants and revocations |
| Regression gate | Can fail on newly introduced findings above a chosen severity without blocking on existing findings |
| Offline reports | Deterministic JSON for automation and a self-contained HTML report for review |

## Quick start

Requires Python 3.10+; no dependencies. Run from the repository root.

```sh
python audit.py examples/current.json --baseline examples/baseline.json
python audit.py examples/current.json --baseline examples/baseline.json --format html > audit-report.html
python -m unittest -v
```

Open `audit-report.html` in a browser. The synthetic demo finds a broad wildcard for a build bot, an unexpected publish grant, and a missing required grant. The comparison also shows how access changed for each affected subject.

## Use as a release check

```sh
python audit.py examples/current.json --baseline examples/baseline.json --fail-on-regressions --min-severity high
```

On the demo this prints a complete report and exits **1**. Use `--fail-on-findings` instead to check every current finding. Default output is JSON, and the default minimum severity is `medium`. The severity threshold changes the exit code, not what appears in a report.

| Exit | Meaning |
|---|---|
| 0 | Valid report; selected gate passed or no gate requested |
| 1 | Valid report; selected gate found a blocking issue |
| 2 | Invalid CLI options or input; inspect stderr |

## Model and algorithm

- A snapshot has a `roles` map (each role has `inherits` and `permissions`) and a `subjects` map (each subject has assigned `roles`, explicit `allowed` permissions, and `required` permissions).
- A topological pass propagates grants and detects cycles. A cached breadth-first search follows parent links to find a shortest explanation for each permission. Sorting makes the tie-breaking and output repeatable.
- Findings are matched by **subject + finding type + permission**. A finding is new when that combination was absent in the baseline, including when an allowlist edit makes an existing grant newly noncompliant.
- A wildcard such as `secrets:*` is flagged as broad but not expanded. This is an additive role model, not a simulator for provider-specific deny rules, resource scopes, conditional access, or wildcard precedence. Reports may contain sensitive subject and role names; review before sharing.

The test suite covers invalid snapshots, duplicate keys, cycles, multi-parent inheritance, shortest routes, report repeatability, regression states, severity filtering, and HTML output. The examples are synthetic. This is an original AI-assisted portfolio project.

```text
audit.py                  CLI, validation, analysis, reports
tests.py                  subprocess-based CLI tests
examples/{baseline,current}.json
```
