"""
SentinelAgents - Main Pipeline Orchestrator

This is the central coordinator for the multi-agent security analysis pipeline:

    1. Code Analyzer       → Bandit + AST analysis
    2. Math Scorer        → TCS, Entropy, BRS, FRS formulas
    3. Debate Agents      → Prosecutor vs Defender vs Judge
    4. Risk Assessor      → Final risk classification
    5. Network Isolator   → Istio policy generation

Full audit trail and reproducibility for each step.
"""

import json
import re
import sys
from typing import List, Dict, Optional
from pathlib import Path
from datetime import datetime

from agents.code_analyzer import CodeAnalyzer
from agents.math_scorer import (
    calculate_taint_confidence_score,
    calculate_shannon_entropy,
    calculate_blast_radius_score,
    calculate_final_risk_score,
    calculate_llm_weight,
    interpret_risk_level,
)
from agents.debate_coordinator import run_ping_pong_debate
from agents.network_isolator import generate_network_policy, save_policies, extract_network_calls
from agents.repo_scanner import RepoScanner, load_file_content

from dotenv import load_dotenv
load_dotenv()

class SentinelPipeline:
    """Main orchestrator for the security analysis pipeline."""

    def __init__(self, output_dir: str = "outputs"):
        """
        Initialize the pipeline.

        Args:
            output_dir: Directory for output files
        """
        self.output_dir = output_dir
        self.findings = []
        self.timestamp = datetime.now().isoformat()
        self.last_source = ""
        self.scanned_files_count = 0

    @staticmethod
    def _count_pattern_hits(text: str, patterns: List[str]) -> int:
        if not text:
            return 0
        total = 0
        for pattern in patterns:
            total += len(re.findall(pattern, text, flags=re.IGNORECASE))
        return total

    def _estimate_sanitization_rate(self, cwe: str, function_body: str, code_snippet: str) -> float:
        text = f"{function_body}\n{code_snippet}".strip()
        if not text:
            return 0.0

        if cwe == "CWE-89":
            unsafe_patterns = [
                r"\.execute\(\s*query",
                r"\.execute\(\s*f[\"']",
                r"SELECT[^\\n]*\{",
                r"ORDER\s+BY\s+\{",
                r"\+\s*[\"']\s*(SELECT|INSERT|UPDATE|DELETE)"
            ]
            sanitizer_patterns = [
                r"\.execute\(\s*[^,\n]+,\s*\(",
                r"prepareStatement\(",
                r"\b(allowlist|whitelist|validate|sanitize|escape)\b",
                r"\b(allowed_columns|allowed_fields|allowed_sort)\b"
            ]
        elif cwe == "CWE-502":
            unsafe_patterns = [
                r"pickle\.load[s]?\(",
                r"yaml\.load\(",
                r"\beval\(",
                r"\bexec\("
            ]
            sanitizer_patterns = [
                r"yaml\.safe_load\(",
                r"SafeLoader",
                r"ast\.literal_eval\(",
                r"json\.loads\(",
                r"\b(validate|schema|allowlist|whitelist)\b"
            ]
        elif cwe == "CWE-798":
            unsafe_patterns = [r"(api[_-]?key|token|password|secret)\s*=\s*[\"']"]
            sanitizer_patterns = [r"(os\.environ|getenv|vault|secretmanager|kms)"]
        else:
            unsafe_patterns = [r"(eval|exec|pickle\.load|yaml\.load|\.execute\()"]
            sanitizer_patterns = [r"(safe_load|literal_eval|parameterized|validate|sanitize)"]

        unsafe_hits = max(1, self._count_pattern_hits(text, unsafe_patterns))
        sanitizer_hits = self._count_pattern_hits(text, sanitizer_patterns)
        return round(min(0.95, sanitizer_hits / (unsafe_hits + sanitizer_hits)), 3)

    @staticmethod
    def _estimate_taint_path_exists(cwe: str, function_body: str, code_snippet: str) -> bool:
        text = f"{function_body}\n{code_snippet}"
        source_patterns = [
            r"\b(username|password|user_input|request|params|query|body|input)\b",
            r"\bargv\b|\bargs\b|\bkwargs\b"
        ]
        if cwe == "CWE-89":
            sink_patterns = [r"\.execute\(", r"\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b"]
        elif cwe == "CWE-502":
            sink_patterns = [r"pickle\.load[s]?\(", r"yaml\.load\(", r"\beval\(", r"\bexec\("]
        elif cwe == "CWE-798":
            sink_patterns = [r"(api[_-]?key|token|password|secret)\s*="]
        else:
            sink_patterns = [r"(eval|exec|load|execute|password|token|secret)"]

        has_source = any(re.search(p, text, flags=re.IGNORECASE) for p in source_patterns)
        has_sink = any(re.search(p, text, flags=re.IGNORECASE) for p in sink_patterns)
        return (has_source and has_sink) or bool(code_snippet.strip())

    @staticmethod
    def _is_internal_host(host: str) -> bool:
        host = (host or "").lower()
        internal_markers = [
            "internal", "svc.cluster.local", ".svc", ".local", "db", "database",
            "postgres", "mysql", "redis", "mongo", "localhost", "127.0.0.1"
        ]
        return any(marker in host for marker in internal_markers)

    def _estimate_reachable_services(
        self,
        cwe: str,
        function_body: str,
        code_snippet: str,
        file_content: str,
        finding: Dict
    ) -> int:
        calls = extract_network_calls(function_body, [finding])
        if not calls and file_content:
            calls = extract_network_calls(file_content, [finding])

        unique_services = {
            c.get("host", "").lower() for c in calls if self._is_internal_host(c.get("host", ""))
        }

        # SQL injection can still impact a DB even when host is not explicitly present in code.
        if cwe == "CWE-89" and not unique_services:
            sql_indicators = f"{function_body}\n{code_snippet}"
            if re.search(r"\.execute\(|\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b", sql_indicators, flags=re.IGNORECASE):
                unique_services.add("database")

        return len(unique_services)

    @staticmethod
    def _estimate_data_sensitivity_weight(cwe: str, function_body: str, code_snippet: str) -> float:
        text = f"{function_body}\n{code_snippet}".lower()

        if re.search(r"(payment|card|cvv|iban|secret|token|api_key|password|credential)", text):
            return 4.0
        if re.search(r"(email|phone|ssn|dob|address|customer|user_id|personal)", text):
            return 3.0
        if re.search(r"(internal|inventory|employee|admin|private)", text):
            return 2.0

        if cwe == "CWE-798":
            return 4.0
        if cwe == "CWE-502":
            return 3.0
        if cwe == "CWE-89":
            return 2.5
        return 1.0

    def analyze_file(self, filepath: str, human_feedback: Optional[List[Dict]] = None) -> List[Dict]:
        """
        Analyze a single source file through the full pipeline.
        Supports Python, Java, JS, TS, PHP — both local paths and GitHub raw URLs.

        Args:
            filepath: Local path or raw GitHub URL to a source file
            human_feedback: Optional analyst decisions from a previous run

        Returns:
            List of findings
        """
        import tempfile, os

        # Stage 1: Code Analysis
        print(f"\n[Stage 1] Analyzing {filepath}...")
        analyzer = CodeAnalyzer()
        file_content = load_file_content(filepath)

        if not file_content:
            return []

        # For Python files from URLs, Bandit needs a real temp file on disk
        is_remote = filepath.startswith("http")
        is_python = filepath.lower().endswith(".py")
        scan_path = filepath

        if is_remote and is_python:
            suffix = os.path.splitext(filepath.split("/")[-1])[1] or ".py"
            tmp = tempfile.NamedTemporaryFile(mode="w", suffix=suffix,
                                             delete=False, encoding="utf-8")
            tmp.write(file_content)
            tmp.flush()
            tmp.close()
            scan_path = tmp.name

        try:
            findings = analyzer.analyze_file(file_content, scan_path)
        finally:
            if is_remote and is_python and scan_path != filepath:
                os.unlink(scan_path)

        if not findings:
            print(f"  -> No vulnerabilities detected")
            return []

        print(f"  -> Found {len(findings)} potential vulnerability/vulnerabilities")

        # Process each finding through remaining stages
        processed_findings = []
        for finding in findings:
            processed = self._process_finding(finding, filepath, human_feedback=human_feedback or [])
            if processed:
                processed_findings.append(processed)

        return processed_findings

    def _process_finding(self, finding: Dict, filepath: str, human_feedback: Optional[List[Dict]] = None) -> Optional[Dict]:
        """
        Process a single finding through stages 2-5.

        Args:
            finding: Finding from code analyzer
            filepath: Source file path
            human_feedback: Analyst decisions from a previous run

        Returns:
            Enriched finding dict or None
        """
        cwe = finding.get("vulnerability", {}).get("cwe_id", "UNKNOWN")
        print(f"  Processing {cwe}...")

        # Check for analyst feedback on this specific finding
        analyst_entry = None
        if human_feedback:
            analyst_entry = next(
                (fb for fb in human_feedback
                 if fb.get("cwe") == cwe and (not fb.get("file") or fb.get("file") == filepath)),
                None
            )
        if analyst_entry:
            decision = analyst_entry.get("analyst_decision", "")
            note = analyst_entry.get("analyst_note", "")
            note_suffix = f" — Analyst note: {note}" if note else ""
            print(f"    [Human Feedback] Analyst marked this as: {decision.upper()}{note_suffix}")
            if decision == "dismissed":
                print(f"    -> Skipping re-debate: analyst dismissed this finding as a false positive.")
                return None  # honour the human decision
            if decision == "confirmed":
                print(f"    -> Analyst confirmed this finding. Debate will reinforce the verdict.")
        function_body = finding.get("pipeline_state", {}).get("code_analyzer", {}).get(
            "ast_analysis", {}
        ).get("function_body", "")
        code_snippet = finding.get("code_snippet", "")
        file_content = load_file_content(filepath) or ""

        # Stage 2: Math Scoring
        print(f"    [Stage 2] Calculating mathematical scores...")
        sanitization_rate = self._estimate_sanitization_rate(cwe, function_body, code_snippet)
        taint_path_exists = self._estimate_taint_path_exists(cwe, function_body, code_snippet)
        reachable_services = self._estimate_reachable_services(
            cwe, function_body, code_snippet, file_content, finding
        )
        data_sensitivity_weight = self._estimate_data_sensitivity_weight(cwe, function_body, code_snippet)

        tcs = calculate_taint_confidence_score(
            taint_path_exists=taint_path_exists,
            sanitization_rate=sanitization_rate
        )
        entropy = calculate_shannon_entropy(
            code_snippet
        )
        brs = calculate_blast_radius_score(
            reachable_services=reachable_services,
            data_sensitivity_weight=data_sensitivity_weight
        )

        print(
            "      "
            f"TCS={tcs:.3f} (sanitization_rate={sanitization_rate:.3f}) | "
            f"Entropy={entropy:.3f} | "
            f"BRS={brs:.3f} (reachable_services={reachable_services}, sensitivity={data_sensitivity_weight:.1f})"
        )

        # Stage 3: Debate

        print(f"    [Stage 3] Conducting prosecutor/defender debate...")
        math_scores = {
            "taint_confidence_score": tcs,
            "entropy": entropy,
            "blast_radius_score": brs,
            "sanitization_rate": sanitization_rate,
            "reachable_services": reachable_services,
            "data_sensitivity_weight": data_sensitivity_weight
        }
        debate_result = run_ping_pong_debate(finding, math_scores)
        verdict = debate_result["verdict"]["verdict"]
        ratio = debate_result["verdict"]["verdict_ratio"]

        print(f"      Verdict: {verdict} (ratio: {ratio:.2f})")

        # Stage 4: Risk Assessment
        print(f"    [Stage 4] Assessing final risk...")
        cvss_base = {
            "CWE-89": 9.0,   # SQL Injection
            "CWE-798": 7.5,  # Hardcoded Secrets
            "CWE-502": 9.8   # Insecure Deserialization
        }.get(cwe, 5.0)


        is_confirmed = verdict == "CONFIRMED"
        llm_weight = calculate_llm_weight(
            prosecution_confidence=debate_result["verdict"].get("prosecutor_confidence", 0.5),
            defense_confidence=debate_result["verdict"].get("defender_confidence", 0.5),
            is_confirmed=is_confirmed
        )

        frs = calculate_final_risk_score(cvss_base, tcs, brs, llm_weight)
        risk_level, recommended_action = interpret_risk_level(frs)

        print(f"      FRS={frs:.2f} | Risk: {risk_level} | Action: {recommended_action}")

        # Stage 5: Network Isolation
        print(f"    [Stage 5] Generating network policy...")
        network_policy = generate_network_policy(finding, frs, risk_level, ratio)

        if network_policy:
            print(f"      -> Generated Istio AuthorizationPolicy")
        else:
            print(f"      -> Policy not needed (risk level: {risk_level})")

        # Build enriched finding
        enriched_finding = {
            "file": filepath,
            "vulnerability": finding.get("vulnerability", {}),
            "severity": risk_level,
            "risk_score": round(frs, 2),
            "verdict": verdict,
            "verdict_ratio": round(ratio, 2),
            "pipeline_state": {
                "code_analyzer": finding.get("pipeline_state", {}).get("code_analyzer", {}),
                "math_scores": {
                    "taint_confidence_score": tcs,
                    "sanitization_rate": sanitization_rate,
                    "shannon_entropy": entropy,
                    "blast_radius_score": brs,
                    "reachable_services": reachable_services,
                    "data_sensitivity_weight": data_sensitivity_weight,
                    "final_risk_score": frs
                },
                "debate": debate_result,
                "generator": {
                    "risk_level": risk_level,
                    "recommended_action": recommended_action,
                    "cvss_base": cvss_base,
                    "llm_weight": llm_weight
                },
                "network_policy": network_policy
            }
        }

        return enriched_finding

    def analyze_repository(self, source: str) -> List[Dict]:
        """
        Analyze entire repository.

        Args:
            source: GitHub URL, local directory, or file path

        Returns:
            List of all findings
        """
        print(f"\n=== SentinelAgents Pipeline ===")
        print(f"Source: {source}")
        print(f"Timestamp: {self.timestamp}\n")

        # Load human analyst feedback from previous run (if any)
        feedback_path = Path(self.output_dir) / "human_feedback.json"
        human_feedback = []
        if feedback_path.exists():
            try:
                with feedback_path.open("r", encoding="utf-8") as f:
                    human_feedback = json.load(f)
                feedback_path.unlink(missing_ok=True)  # consume once
            except (json.JSONDecodeError, OSError):
                human_feedback = []

        if human_feedback:
            print("=== Analyst Feedback (Human-in-the-Loop Context) ===")
            for fb in human_feedback:
                decision = fb.get("analyst_decision", "unknown")
                note     = fb.get("analyst_note", "")
                file_    = fb.get("file", "?")
                cwe      = fb.get("cwe", "?")
                line = f"  [{decision.upper()}] {file_} ({cwe})"
                if note:
                    line += f" — Note: {note}"
                print(line)
            print("=" * 52 + "\n")

        # Scan for Python files
        scanner = RepoScanner(source)
        python_files = scanner.scan()
        self.last_source = source
        self.scanned_files_count = len(python_files)

        print(f"Found {len(python_files)} Python file(s) to analyze\n")

        # Analyze each file (pass human_feedback as context hint)
        all_findings = []
        for filepath in python_files:
            findings = self.analyze_file(filepath, human_feedback=human_feedback)
            all_findings.extend(findings)

        self.findings = all_findings

        # Summary
        print(f"\n=== Pipeline Complete ===")
        print(f"Total findings: {len(all_findings)}")

        critical_count = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
        high_count = sum(1 for f in all_findings if f.get("severity") == "HIGH")

        if critical_count > 0:
            print(f"  CRITICAL: {critical_count}")
        if high_count > 0:
            print(f"  HIGH: {high_count}")

        return all_findings

    def save_report(self, filename: str = "sentinel_report.json", append: bool = False) -> str:
        """
        Save findings to JSON report.

        Args:
            filename: Output filename
            append: If True, merge into an existing report. Defaults to False so
                each pipeline run produces a clean standalone report.

        Returns:
            Path to saved report
        """
        Path(self.output_dir).mkdir(parents=True, exist_ok=True)
        filepath = Path(self.output_dir) / filename

        report = {
            "timestamp": self.timestamp,
            "source": self.last_source,
            "scanned_files": self.scanned_files_count,
            "total_findings": len(self.findings),
            "findings": self.findings,
        }

        if append and filepath.exists():
            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    existing = json.load(f)
            except json.JSONDecodeError:
                existing = {"findings": []}

            existing_findings = existing.get("findings", [])
            existing_findings.extend(self.findings)
            report = {
                "timestamp": self.timestamp,
                "source": self.last_source,
                "scanned_files": self.scanned_files_count,
                "total_findings": len(existing_findings),
                "findings": existing_findings,
            }

        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=4)

        print(f"\nReport saved to: {filepath}")
        return str(filepath)

    def save_policies(self) -> List[str]:
        """
        Save network isolation policies.

        Returns:
            List of saved policy file paths
        """
        saved_files = save_policies(self.findings, f"{self.output_dir}/policies")
        print(f"\nPolicies saved: {len(saved_files)} file(s)")
        return saved_files


def main():
    """Command-line interface for the pipeline."""
    if len(sys.argv) < 2:
        print("Usage: python pipeline.py <source>")
        print("\nExamples:")
        print("  python pipeline.py ./test_targets              # Scan local directory")
        print("  python pipeline.py ./test_targets/sqli_login.py # Analyze single file")
        print("  python pipeline.py https://github.com/user/repo # Scan GitHub repo")
        sys.exit(1)

    source = sys.argv[1]

    # Run pipeline
    pipeline = SentinelPipeline()
    findings = pipeline.analyze_repository(source)

    # Save outputs
    pipeline.save_report()
    if any(f.get("severity") in ["HIGH", "CRITICAL"] for f in findings):
        pipeline.save_policies()

    # Exit with appropriate code
    critical_count = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_count = sum(1 for f in findings if f.get("severity") == "HIGH")

    if critical_count > 0:
        sys.exit(2)  # Critical vulnerabilities
    elif high_count > 0:
        sys.exit(1)  # High vulnerabilities
    else:
        sys.exit(0)  # Clean


if __name__ == "__main__":
    main()
