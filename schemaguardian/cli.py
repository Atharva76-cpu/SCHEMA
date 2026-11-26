"""CLI Release Gate entrypoint for SchemaGuardian."""

import argparse
import json
from datetime import datetime, timezone
import os
import sys
from typing import List, Optional

from auditor.engine import AuditEngine
from models.policy import PolicyValidationError, load_policy
from models.schema_model import AuditConfig, Finding, SEVERITIES, SEVERITY_ORDER
from parser.sql_parser import SchemaParserError, parse_mysql_ddl
from reports.formatter import format_json_report


def parse_cli_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Parses command line arguments."""
    parser = argparse.ArgumentParser(
        prog="schemaguardian",
        description="SchemaGuardian — Explainable Database Schema Release Gate.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Available commands")

    audit_parser = subparsers.add_parser("audit", help="Audit SQL schema definitions against policy")
    audit_parser.add_argument("schema_path", help="Path to SQL DDL schema file (.sql)")
    audit_parser.add_argument(
        "--policy",
        help="Path to schemaguardian.yaml policy file (default: built-in defaults with fail_on: high)",
        default=None,
    )
    audit_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format: 'text' for human-readable terminal summary, 'json' for CI/automation (default: text)",
    )
    audit_parser.add_argument(
        "--now",
        help="Injected ISO 8601 UTC timestamp for reproducible evaluation (e.g. 2026-11-23T12:00:00Z)",
        default=None,
    )
    audit_parser.add_argument(
        "--baseline",
        help="Path to baseline JSON file (produced by `schemaguardian baseline`) to baseline certain findings",
        default=None,
    )

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Generate baseline fingerprint report from schema audit",
    )
    baseline_parser.add_argument(
        "schema_path",
        help="Path to SQL DDL schema file (.sql)",
    )
    baseline_parser.add_argument(
        "--policy",
        help="Path to schemaguardian.yaml policy file (default: built-in defaults with fail_on: high)",
        default=None,
    )
    baseline_parser.add_argument(
        "--output",
        required=True,
        help="Path to output baseline JSON file",
    )
    baseline_parser.add_argument(
        "--now",
        help="Injected ISO 8601 UTC timestamp for reproducible evaluation (e.g. 2026-11-23T12:00:00Z)",
        default=None,
    )

    args = parser.parse_args(argv)
    if not args.subcommand:
        parser.print_help(sys.stderr)
        sys.exit(2)
    return args


def validate_now_timestamp(now_str: Optional[str]) -> Optional[str]:
    """Validates ISO 8601 timestamp string. Returns trimmed, validated string or raises ValueError."""
    if now_str is None:
        return None
    trimmed = now_str.strip()
    if not trimmed:
        raise ValueError("Invalid ISO 8601 timestamp for --now: empty timestamp string")
    try:
        # Normalize trailing Z to +00:00 for robust ISO parsing across Python versions
        dt = datetime.fromisoformat(trimmed.replace("Z", "+00:00"))
        return trimmed
    except Exception as exc:
        raise ValueError(f"Invalid ISO 8601 timestamp for --now: '{now_str}' ({str(exc)})") from exc


def render_text_report(
    schema_path: str,
    dialect: str,
    table_count: int,
    policy_source: str,
    fail_on: str,
    findings: List[Finding],
    warnings: List[str],
    gate_failed: bool,
    failing_count: int,
    incomplete: bool = False,
    failed_rule_ids: Optional[List[str]] = None,
) -> str:
    """Renders human-readable terminal output sorted by severity, table, and column."""
    lines: List[str] = []
    lines.append("================================================================================")
    lines.append("SchemaGuardian -- Database Schema Release Gate")
    lines.append("================================================================================")
    lines.append(f"Target Schema : {schema_path} (Dialect: {dialect}, Tables: {table_count})")
    lines.append(f"Policy Source : {policy_source}")
    lines.append(f"Gating Policy : fail_on = '{fail_on}'")
    lines.append("--------------------------------------------------------------------------------")

    if warnings:
        lines.append("Warnings:")
        for w in warnings:
            lines.append(f"  [WARN] {w}")
        lines.append("--------------------------------------------------------------------------------")

    if not findings:
        lines.append("No schema issues detected. All checks passed.")
    else:
        lines.append(f"Findings ({len(findings)} total):")
        lines.append("")
        for f in findings:
            obj_desc = f"{f.table or ''}"
            if f.column:
                obj_desc += f".{f.column}" if obj_desc else f.column
            if not obj_desc:
                obj_desc = "(schema)"

            sev_badge = f"[{f.severity.upper()}]".ljust(16)
            baselined_tag = " [BASELINED]" if f.baselined else ""
            lines.append(f"{sev_badge} {f.rule_id}: {f.title} -> {obj_desc}{baselined_tag}")
            lines.append(f"                 Fingerprint   : {f.fingerprint}")
            lines.append(f"                 Rationale     : {f.rationale}")
            lines.append(f"                 Recommendation: {f.recommendation}")
            if f.limitations:
                lines.append(f"                 Limitations   : {f.limitations}")
            lines.append("")

    lines.append("--------------------------------------------------------------------------------")
    # Severity breakdown (only non-baselined findings)
    active_findings = [f for f in findings if not f.baselined]
    baselined_count = len(findings) - len(active_findings)
    sev_counts = {s: 0 for s in SEVERITIES}
    for f in active_findings:
        sev = f.severity.lower()
        if sev in sev_counts:
            sev_counts[sev] += 1

    counts_str = " | ".join(f"{s}: {sev_counts[s]}" for s in SEVERITIES)
    if baselined_count:
        counts_str += f" (baselined: {baselined_count})"
    lines.append(f"Severity Breakdown: {counts_str}")

    if gate_failed:
        lines.append(
            f"Gate Result       : FAILED (Exit Code 1) -- {failing_count} finding(s) meet or exceed fail_on threshold '{fail_on}'."
        )
    else:
        if fail_on == "never":
            lines.append("Gate Result       : PASSED (Exit Code 0) -- fail_on is set to 'never'.")
        else:
            lines.append(
                f"Gate Result       : PASSED (Exit Code 0) -- 0 findings meet or exceed fail_on threshold '{fail_on}'."
            )

    if incomplete and failed_rule_ids:
        lines.append(f"Audit Status      : INCOMPLETE (Exit Code 2) -- rule(s) failed: {', '.join(sorted(failed_rule_ids))}")

    lines.append("================================================================================")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint. Returns exit code 0, 1, or 2."""
    try:
        args = parse_cli_args(argv)
    except SystemExit as exc:
        return exc.code
    except Exception as exc:
        sys.stderr.write(f"internal error: {type(exc).__name__}: {str(exc)}\n")
        return 2

    try:
        # 1. Validate --now parameter if supplied
        try:
            now_utc = validate_now_timestamp(args.now)
        except ValueError as exc:
            sys.stderr.write(f"Error: {str(exc)}\n")
            return 2

        # 2. Verify schema file exists
        if not os.path.isfile(args.schema_path):
            sys.stderr.write(f"Error: Schema file not found: '{args.schema_path}'\n")
            return 2

        try:
            with open(args.schema_path, "r", encoding="utf-8") as f:
                sql_text = f.read()
        except Exception as exc:
            sys.stderr.write(f"Error reading schema file '{args.schema_path}': {str(exc)}\n")
            return 2

        # 3. Load policy file
        raw_policy_content: Optional[str] = None
        if args.policy:
            if not os.path.isfile(args.policy):
                sys.stderr.write(f"Policy Error: Policy file not found: '{args.policy}'\n")
                return 2
            try:
                with open(args.policy, "r", encoding="utf-8") as f:
                    raw_policy_content = f.read()
            except Exception as exc:
                sys.stderr.write(f"Policy Error reading '{args.policy}': {str(exc)}\n")
                return 2

        try:
            config = load_policy(args.policy)
            if args.policy:
                resolved_policy_path = os.path.abspath(args.policy)
                short_hash = (config.policy_sha256 or "")[:12]
                policy_source = f"{resolved_policy_path} (hash: {short_hash})"
                json_source_path = resolved_policy_path
            else:
                policy_source = "built-in defaults"
                json_source_path = None
        except PolicyValidationError as exc:
            sys.stderr.write(f"Policy Error: {str(exc)}\n")
            return 2

        # 4. Parse MySQL DDL
        try:
            schema = parse_mysql_ddl(sql_text, source_name=os.path.basename(args.schema_path))
        except SchemaParserError as exc:
            sys.stderr.write(f"Parse Error: {str(exc)}\n")
            return 2

        # 5. Execute Audit Engine
        engine = AuditEngine(config=config)
        findings, failed_rule_ids = engine.run(schema)
        is_incomplete = len(failed_rule_ids) > 0

        # --- Baseline handling for audit subcommand ---
        baselined_fingerprints = set()
        is_baseline_valid = True
        baseline_path = getattr(args, "baseline", None)

        if args.subcommand == "audit" and baseline_path:
            # Validate baseline file exists
            if not os.path.isfile(baseline_path):
                sys.stderr.write(f"Error: Baseline file not found: '{baseline_path}'\n")
                return 2
            try:
                with open(baseline_path, "r", encoding="utf-8") as f:
                    baseline_data = json.load(f)
            except json.JSONDecodeError as exc:
                sys.stderr.write(f"Error: Baseline file is not valid JSON: '{baseline_path}' ({exc})\n")
                return 2
            except Exception as exc:
                sys.stderr.write(f"Error reading baseline file '{baseline_path}': {str(exc)}\n")
                return 2

            # Validate baseline structure
            if baseline_data.get("baseline_version") != "1":
                sys.stderr.write(f"Error: Baseline file has unexpected version: expected '1', got '{baseline_data.get('baseline_version')}'\n")
                return 2

            fp_list = baseline_data.get("fingerprints")
            if not isinstance(fp_list, list) or not all(isinstance(f, str) for f in fp_list):
                sys.stderr.write(f"Error: Baseline 'fingerprints' must be a list of strings\n")
                return 2

            baselined_fingerprints = set(fp_list)
            # Fingerprints should be sorted per baseline writer, but we use a set for lookup

        # Handle baseline subcommand (standalone baseline generation)
        if args.subcommand == "baseline":
            if is_incomplete:
                for rid in sorted(failed_rule_ids):
                    sys.stderr.write(f"audit incomplete: rule {rid} failed\n")
                return 2
            else:
                # Write baseline JSON file
                fingerprints = sorted([f.fingerprint for f in findings])

                # Build reproducibility block using the now_utc already validated earlier
                from reports.formatter import compute_content_sha256, ENGINE_VERSION, RULESET_VERSION

                policy_sha256_val = (
                    config.policy_sha256
                    if config.policy_sha256 is not None
                    else compute_content_sha256(raw_policy_content)
                )

                reproducibility_block = {
                    "engine_version": ENGINE_VERSION,
                    "ruleset_version": RULESET_VERSION,
                    "dialect": schema.dialect,
                    "input_sha256": compute_content_sha256(sql_text),
                    "policy_sha256": policy_sha256_val,
                    "is_default_policy": config.is_default_policy,
                    "timestamp_utc": now_utc or datetime.now(timezone.utc).isoformat(),
                    "signing_status": "unsigned (cryptographic signing planned for future release)",
                }

                baseline_report = {
                    "baseline_version": "1",
                    "fingerprints": fingerprints,
                    "reproducibility_block": reproducibility_block,
                }

                # Ensure output directory exists
                output_dir = os.path.dirname(args.output)
                if output_dir and not os.path.exists(output_dir):
                    os.makedirs(output_dir, exist_ok=True)

                with open(args.output, "w", encoding="utf-8") as f:
                    json.dump(baseline_report, f, indent=2)

                return 0

        # Adjust findings: mark baselined fingerprints
        for f in findings:
            if f.fingerprint in baselined_fingerprints:
                f.baselined = True
            else:
                f.baselined = False

        # 6. Evaluate Gate Decision
        # Only consider non-baselined findings for the gate
        non_baselined_findings = [f for f in findings if not f.baselined]
        gate_failed = config.should_fail(non_baselined_findings)

        # Count failing findings for reporting (only non-baselined)
        failing_count = 0
        threshold = (config.fail_on or "high").lower().strip()
        if threshold != "never" and threshold in SEVERITY_ORDER:
            t_rank = SEVERITY_ORDER[threshold]
            failing_count = sum(
                1 for f in non_baselined_findings
                if SEVERITY_ORDER.get(f.severity.lower(), 99) <= t_rank
            )

        # 7. Output according to format
        # Warnings go to stderr in both formats
        for w in schema.parse_warnings:
            sys.stderr.write(f"Warning: {w}\n")

        if args.format == "json":
            # JSON output goes exclusively to stdout
            report_json = format_json_report(
                schema=schema,
                findings=findings,
                raw_sql=sql_text,
                policy_content=raw_policy_content,
                now_utc=now_utc,
                is_default_policy=config.is_default_policy,
                incomplete=is_incomplete,
                failed_rule_ids=failed_rule_ids,
                source_path=json_source_path,
                policy_sha256=config.policy_sha256,
            )
            sys.stdout.write(report_json + "\n")
        else:
            text_output = render_text_report(
                schema_path=args.schema_path,
                dialect=schema.dialect,
                table_count=len(schema.tables),
                policy_source=policy_source,
                fail_on=config.fail_on,
                findings=findings,
                warnings=schema.parse_warnings,
                gate_failed=gate_failed,
                failing_count=failing_count,
                incomplete=is_incomplete,
                failed_rule_ids=failed_rule_ids,
            )
            sys.stdout.write(text_output + "\n")

        # Exit 2 if any rule failed (audit incomplete), regardless of gate result
        if is_incomplete:
            for rid in sorted(failed_rule_ids):
                sys.stderr.write(f"audit incomplete: rule {rid} failed\n")
            return 2

        return 1 if gate_failed else 0

    except Exception as exc:
        sys.stderr.write(f"internal error: {type(exc).__name__}: {str(exc)}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
