#!/usr/bin/env python3
"""Inspect synthetic role assignments offline. Requires Python 3.10+."""
import argparse
from collections import deque
from html import escape
import json
import re
import sys
from pathlib import Path

IDENT = re.compile(r"[A-Za-z0-9._:@-]+")
PERM = re.compile(r"[A-Za-z0-9._:@*/-]+")
MAX_BYTES = 1_000_000


class InvalidPolicy(ValueError):
    pass


def fields(obj, required, where):
    if not isinstance(obj, dict) or set(obj) != set(required):
        raise InvalidPolicy(f"{where}: expected fields {', '.join(sorted(required))}")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidPolicy(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def strings(values, pattern, where):
    if not isinstance(values, list) or any(
        not isinstance(v, str) or not pattern.fullmatch(v) for v in values
    ):
        raise InvalidPolicy(f"{where}: expected a list of valid strings")
    if len(set(values)) != len(values):
        raise InvalidPolicy(f"{where}: duplicate list entry")
    return set(values)


def identities(mapping, where):
    if not isinstance(mapping, dict) or any(not IDENT.fullmatch(k) for k in mapping):
        raise InvalidPolicy(f"{where}: expected an object keyed by identifiers")


def effective_permissions(snapshot):
    fields(snapshot, {"roles", "subjects"}, "snapshot")
    roles, subjects = snapshot["roles"], snapshot["subjects"]
    identities(roles, "roles")
    identities(subjects, "subjects")
    direct, parents, children = {}, {}, {role: [] for role in roles}
    for role, definition in sorted(roles.items()):
        fields(definition, {"inherits", "permissions"}, f"roles.{role}")
        parents[role] = strings(definition["inherits"], IDENT, f"{role}.inherits")
        direct[role] = strings(definition["permissions"], PERM, f"{role}.permissions")
        unknown = parents[role] - roles.keys()
        if unknown:
            raise InvalidPolicy(f"{role}: unknown parent roles {sorted(unknown)}")
        for parent in sorted(parents[role]):
            children[parent].append(role)

    declared = {role: grants.copy() for role, grants in direct.items()}

    # Topological traversal avoids recursion limits on deep inheritance graphs.
    pending = {role: len(items) for role, items in parents.items()}
    ready = [role for role in sorted(roles) if pending[role] == 0]
    for role in ready:
        for child in children[role]:
            direct[child].update(direct[role])
            pending[child] -= 1
            if pending[child] == 0:
                ready.append(child)
    if len(ready) != len(roles):
        blocked = sorted(role for role, count in pending.items() if count)
        raise InvalidPolicy(f"inheritance cycle; affected roles: {blocked}")

    witnesses = {}

    def paths_from(start):
        # BFS finds one shortest route to a declaring role per permission.
        # Sorted parents make equal-length choices reproducible.
        if start not in witnesses:
            predecessor = {start: None}
            queue = deque([start])
            by_permission = {}
            while queue:
                role = queue.popleft()
                for permission in sorted(declared[role]):
                    if permission not in by_permission:
                        path, cursor = [], role
                        while cursor is not None:
                            path.append(cursor)
                            cursor = predecessor[cursor]
                        by_permission[permission] = list(reversed(path))
                for parent in sorted(parents[role]):
                    if parent not in predecessor:
                        predecessor[parent] = role
                        queue.append(parent)
            witnesses[start] = by_permission
        return witnesses[start]

    results = {}
    for subject, definition in sorted(subjects.items()):
        fields(definition, {"roles", "allowed", "required"}, f"subjects.{subject}")
        selected = strings(definition["roles"], IDENT, f"{subject}.roles")
        unknown = selected - roles.keys()
        if unknown:
            raise InvalidPolicy(f"{subject}: unknown assigned roles {sorted(unknown)}")
        allowed = strings(definition["allowed"], PERM, f"{subject}.allowed")
        required = strings(definition["required"], PERM, f"{subject}.required")
        if required - allowed:
            raise InvalidPolicy(f"{subject}: required permissions must be allowed")
        if any("*" in permission for permission in allowed):
            raise InvalidPolicy(f"{subject}: allowlist must contain explicit permissions")
        provenance = {}
        for role in sorted(selected):
            for permission in sorted(direct[role]):
                provenance.setdefault(permission, []).append(role)
        routes = {p: [paths_from(role)[p] for role in assigned]
                  for p, assigned in provenance.items()}
        results[subject] = (provenance, allowed, required, routes)
    return results


def findings_for(users):
    findings, effective = [], {}
    for subject, (provenance, allowed, required, routes) in users.items():
        grants = set(provenance)
        effective[subject] = sorted(grants)
        for severity, code, relevant in (
            ("high", "BROAD_GRANT", {p for p in grants if "*" in p}),
            ("medium", "EXCESS_GRANT", {p for p in grants - allowed if "*" not in p}),
            ("medium", "MISSING_REQUIRED", required - grants),
        ):
            for permission in sorted(relevant):
                findings.append({
                    "severity": severity, "code": code, "subject": subject,
                    "permission": permission, "assigned_roles": provenance.get(permission, []),
                    "grant_paths": routes.get(permission, []),
                })
    return findings, effective


def fingerprint(finding):
    return (finding["subject"], finding["code"], finding["permission"])


def audit(snapshot, baseline=None):
    users = effective_permissions(snapshot)
    findings, effective = findings_for(users)
    report = {"schema_version": 2, "effective_permissions": effective, "findings": findings,
              "summary": {level: sum(f["severity"] == level for f in findings)
                          for level in ("high", "medium")}}
    if baseline is not None:
        old = effective_permissions(baseline)
        changes = {}
        for subject in sorted(old.keys() | users.keys()):
            after = set(effective.get(subject, []))
            before = set(old[subject][0]) if subject in old else set()
            if subject not in old or subject not in users or before != after:
                changes[subject] = {
                    "status": "added" if subject not in old else
                              "removed" if subject not in users else "changed",
                    "granted": sorted(after - before), "revoked": sorted(before - after),
                }
        report["changes"] = changes
        previous = {fingerprint(f): f for f in findings_for(old)[0]}
        current = {fingerprint(f): f for f in findings}
        report["finding_trend"] = {
            "introduced": [current[k] for k in sorted(current.keys() - previous.keys())],
            "resolved": [previous[k] for k in sorted(previous.keys() - current.keys())],
            "persisting": [current[k] for k in sorted(current.keys() & previous.keys())],
        }
    return report


def html_report(report):
    def table(title, columns, rows):
        headings = "".join(f"<th scope='col'>{escape(c)}</th>" for c in columns)
        body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in row) + "</tr>"
                       for row in rows)
        if not body:
            body = f"<tr><td colspan='{len(columns)}'>None</td></tr>"
        return (f"<section><h2>{escape(title)}</h2><table>"
                f"<thead><tr>{headings}</tr></thead><tbody>{body}</tbody></table></section>")

    states = {fingerprint(f): label for label, findings in report.get("finding_trend", {}).items()
              for f in findings}
    def row(f):
        routes = " / ".join(" → ".join(path) for path in f["grant_paths"])
        return (f["severity"], f["code"], f["subject"], f["permission"],
                states.get(fingerprint(f), "current"), routes or "—")

    columns = ("Severity", "Finding", "Subject", "Permission", "State", "Grant paths")
    findings = report["findings"]
    resolved = report.get("finding_trend", {}).get("resolved", [])
    changes = report.get("changes", {})
    summary = report["summary"]
    intro = f"<p>{summary['high']} high · {summary['medium']} medium</p>"
    change_rows = [(u, d["status"], ", ".join(d["granted"]), ", ".join(d["revoked"]))
                   for u, d in changes.items()]
    style = ("body{font:16px system-ui;margin:3rem auto;padding:0 1rem;max-width:72rem;"
             "color:#20253a;background:#f5f7ff} h1,h2{line-height:1.2} section{overflow:auto}"
             "table{border-collapse:collapse;width:100%;background:white}"
             "td,th{padding:.7rem;border:1px solid #d4d9e8;text-align:left}"
             "th{background:#e5ebfb} td{overflow-wrap:anywhere}")
    return ("<!doctype html><html lang='en'><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<title>Access Policy Audit</title>"
            f"<style>{style}</style><main><h1>Access Policy Audit</h1>{intro}"
            + table("Current findings", columns, map(row, findings))
            + table("Resolved findings", columns, map(row, resolved))
            + table("Effective access changes", ("Subject", "Change", "Granted", "Revoked"),
                    change_rows)
            + "</main></html>\n")


def read_json(path):
    with Path(path).open("rb") as stream:
        data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise InvalidPolicy(f"{path}: file exceeds {MAX_BYTES} bytes")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique_keys)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="current policy JSON")
    parser.add_argument("--baseline", help="earlier policy JSON for comparison")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--fail-on-findings", action="store_true", help="return 1 if findings exist")
    modes.add_argument("--fail-on-regressions", action="store_true", help="fail on newly introduced findings, needs --baseline")
    parser.add_argument("--min-severity", choices=("medium", "high"), default="medium",
                        help="severity threshold for failing; reports retain all findings")
    parser.add_argument("--format", choices=("json", "html"), default="json")
    args = parser.parse_args(argv)
    try:
        if args.fail_on_regressions and not args.baseline:
            raise InvalidPolicy('--fail-on-regressions requires --baseline')
        baseline = read_json(args.baseline) if args.baseline is not None else None
        if args.baseline is not None and baseline is None:
            raise InvalidPolicy("baseline must be a policy object, not null")
        report = audit(read_json(args.snapshot), baseline)
    except (ValueError, OSError, RecursionError) as exc:
        print(f"Invalid snapshot: {exc}", file=sys.stderr)
        return 2
    print(html_report(report) if args.format == "html" else json.dumps(report, indent=2, sort_keys=True),
          end="" if args.format == "html" else "\n")
    candidates = (report["finding_trend"]["introduced"] if args.fail_on_regressions else
                  report["findings"] if args.fail_on_findings else [])
    return int(any(f["severity"] == "high" or args.min_severity == "medium" for f in candidates))


if __name__ == "__main__":
    raise SystemExit(main())
