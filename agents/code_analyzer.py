import ast
import subprocess
import json
import re
from typing import List, Dict, Optional


# ---------------------------------------------------------------------------
# Java / Generic Vulnerability Patterns
# Each entry: (cwe_id, cwe_name, bandit_test_id, severity, confidence, pattern)
# ---------------------------------------------------------------------------
JAVA_VULN_PATTERNS = [
    (
        "CWE-89", "Potential SQL Injection via string concatenation",
        "JAVA-SQL-INJECT", "HIGH", "MEDIUM",
        re.compile(
            r'(executeQuery|executeUpdate|prepareStatement|createStatement)\s*\([^)]*\+\s*[a-zA-Z_][a-zA-Z0-9_]*',
            re.IGNORECASE
        )
    ),
    (
        "CWE-798", "Hardcoded credential or password literal detected",
        "JAVA-HARDCODED-CRED", "HIGH", "MEDIUM",
        re.compile(
            r'(?:password|passwd|secret|apikey|api_key|token)\s*=\s*"[^"]{4,}"',
            re.IGNORECASE
        )
    ),
    (
        "CWE-502", "Use of ObjectInputStream or Java deserialization (readObject)",
        "JAVA-DESERIALIZE", "HIGH", "HIGH",
        re.compile(
            r'new\s+ObjectInputStream|readObject\s*\(|fromXML\s*\(',
            re.IGNORECASE
        )
    ),
    (
        "CWE-78", "Potential OS command injection via Runtime.exec or ProcessBuilder",
        "JAVA-CMD-INJECT", "HIGH", "MEDIUM",
        re.compile(
            r'Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder',
            re.IGNORECASE
        )
    ),
    (
        "CWE-259", "Hardcoded database connection string with credentials",
        "JAVA-HARDCODED-DB", "MEDIUM", "MEDIUM",
        re.compile(
            # Matches both: DriverManager.getConnection("url","user","pass") inline
            # AND: final String PASSWORD = "something" / USER = "root"
            r'DriverManager\.getConnection\s*\([^)]*"[^"]*"[^)]*"[^"]*"'
            r'|\bfinal\b.*\b(?:USER|PASSWORD|PASSWD|DB_USER|DB_PASS)\s*=\s*"[^"]*"',
            re.IGNORECASE
        )
    ),
    (
        "CWE-312", "Hardcoded JDBC URL exposes hostname and database name",
        "JAVA-HARDCODED-URL", "LOW", "MEDIUM",
        re.compile(
            r'(?:String\s+URL|final.*URL)\s*=\s*"jdbc:[^"]+"',
            re.IGNORECASE
        )
    ),
    (
        "CWE-326", "Weak cryptographic algorithm (MD5, SHA1, DES, RC4)",
        "JAVA-WEAK-CRYPTO", "MEDIUM", "HIGH",
        re.compile(
            r'MessageDigest\.getInstance\s*\(\s*"(MD5|SHA-1|SHA1|DES|RC4)"',
            re.IGNORECASE
        )
    ),
    (
        "CWE-601", "Open redirect risk — user-controlled URL in sendRedirect",
        "JAVA-OPEN-REDIRECT", "MEDIUM", "MEDIUM",
        re.compile(
            r'sendRedirect\s*\([^)]*(?:request\.getParameter|getQueryString)',
            re.IGNORECASE
        )
    ),
    (
        "CWE-79", "Potential XSS — unescaped output written to response",
        "JAVA-XSS", "HIGH", "MEDIUM",
        re.compile(
            r'(?:getWriter|out)\.(?:print|println|write)\s*\([^)]*(?:request\.getParameter|getQueryString)',
            re.IGNORECASE
        )
    ),
    (
        "CWE-22", "Path traversal risk — file path built from user input",
        "JAVA-PATH-TRAVERSAL", "HIGH", "MEDIUM",
        re.compile(
            r'new\s+File\s*\([^)]*(?:request\.getParameter|getQueryString)',
            re.IGNORECASE
        )
    ),
    (
        "CWE-400", "HTTP request without timeout (potential DoS)",
        "JAVA-NO-TIMEOUT", "MEDIUM", "LOW",
        re.compile(
            r'(?:openConnection|HttpURLConnection|OkHttpClient)\b(?!.*setConnectTimeout)',
            re.IGNORECASE
        )
    ),
]

class CodeAnalyzer:
    """Static analysis engine combining Bandit + AST parsing."""

    def run_bandit(self, file_path: str) -> dict:
        """
        Run Bandit security scanner and return JSON data directly from stdout.
        No file writing - stays in memory for pipeline efficiency.
        """
        import sys
        import os
        import platform

        # Use the bandit from the current Python environment
        if platform.system() == "Windows":
            bandit_path = os.path.join(os.path.dirname(sys.executable), "bandit.exe")
        else:
            bandit_path = os.path.join(os.path.dirname(sys.executable), "bandit")

        if not os.path.exists(bandit_path):
            bandit_path = "bandit"  # Fallback to PATH

        result = subprocess.run(
            [bandit_path, file_path, "-f", "json", "-q"],
            capture_output=True,
            text=True
        )

        if not result.stdout.strip():
            return {
                "results": [],
                "metrics": {"_totals": {"loc": 0, "nosec": 0}}
            }

        return json.loads(result.stdout)

    def extract_function_context(self, file_path: str, line_number: int) -> dict:
        """
        Given a file and a line number, find which function
        contains that line and return its full source code.

        Args:
            file_path: Path to Python source file
            line_number: Line number to search for (1-indexed)

        Returns:
            dict with function context information
        """
        # Read source code
        with open(file_path, 'r') as f:
            source = f.read()
            source_lines = source.splitlines()

        # Parse into AST
        try:
            tree = ast.parse(source)
        except SyntaxError as e:
            return {
                "function_name": None,
                "function_body": "",
                "start_line": 0,
                "end_line": 0,
                "parameters": [],
                "error": f"Syntax error: {e}"
            }

        # Walk the tree to find which function contains line_number
        target_function = None

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                # Check if line_number falls within this function's range
                # node.lineno is 1-indexed, same as line_number parameter
                if node.lineno <= line_number <= node.end_lineno:
                    target_function = node
                    break  # Found it

        # If no function found, return empty
        if not target_function:
            return {
                "function_name": None,
                "function_body": "",
                "start_line": 0,
                "end_line": 0,
                "parameters": [],
                "error": "No function found containing this line"
            }

        # Extract function source
        start_idx = target_function.lineno - 1  # Convert to 0-indexed
        end_idx = target_function.end_lineno
        function_source_lines = source_lines[start_idx:end_idx]
        function_body = "\n".join(function_source_lines)

        # Extract parameter names
        parameters = []
        for arg in target_function.args.args:
            parameters.append(arg.arg)

        # Handle *args and **kwargs if present
        if target_function.args.vararg:
            parameters.append(f"*{target_function.args.vararg.arg}")
        if target_function.args.kwarg:
            parameters.append(f"**{target_function.args.kwarg.arg}")

        return {
            "function_name": target_function.name,
            "function_body": function_body,
            "start_line": target_function.lineno,
            "end_line": target_function.end_lineno,
            "parameters": parameters
        }

    def run_java_scanner(self, file_content: str, file_path: str) -> dict:
        """
        Regex-based vulnerability scanner for Java (and other JVM/generic) files.
        Returns a Bandit-compatible dict structure.
        """
        results = []
        lines = file_content.splitlines()

        for cwe_id, cwe_name, test_id, severity, confidence, pattern in JAVA_VULN_PATTERNS:
            for line_num, line in enumerate(lines, start=1):
                if pattern.search(line):
                    results.append({
                        "test_id": test_id,
                        "issue_text": cwe_name,
                        "issue_severity": severity,
                        "issue_confidence": confidence,
                        "line_number": line_num,
                        "code": line.strip(),
                        "issue_cwe": {"id": int(cwe_id.split("-")[1])}
                    })
                    break  # Only flag each pattern once per file

        return {
            "results": results,
            "metrics": {"_totals": {"loc": len(lines), "nosec": 0}}
        }

    def extract_java_method_context(self, file_content: str, line_number: int) -> dict:
        """
        Extract the surrounding Java method for a given line number using regex.
        """
        lines = file_content.splitlines()
        method_start = None
        brace_depth = 0
        in_method = False
        method_lines = []
        method_name = None
        params = []

        # Search backwards from line_number to find method signature
        method_sig_re = re.compile(
            r'(?:public|private|protected|static|final|synchronized|\s)+'
            r'[\w<>\[\]]+\s+(\w+)\s*\(([^)]*)\)'
        )

        search_start = max(0, line_number - 30)
        for i in range(line_number - 1, search_start - 1, -1):
            m = method_sig_re.search(lines[i])
            if m:
                method_start = i
                method_name = m.group(1)
                raw_params = m.group(2)
                params = [p.strip().split()[-1] for p in raw_params.split(",") if p.strip()]
                break

        if method_start is None:
            return {"function_name": None, "function_body": "", "parameters": []}

        # Collect body until matching closing brace
        for i in range(method_start, len(lines)):
            method_lines.append(lines[i])
            brace_depth += lines[i].count("{") - lines[i].count("}")
            if brace_depth <= 0 and i > method_start:
                break
            if len(method_lines) > 80:
                break  # Safety cap

        return {
            "function_name": method_name,
            "function_body": "\n".join(method_lines),
            "parameters": params
        }

    def analyze_file(self, file_content: str, file_path: str) -> List[Dict]:
        """
        Full Code Analyzer pipeline step.
        Routes to the correct scanner based on file extension.

        Args:
            file_content: Source code content
            file_path: Path or URL to the source file

        Returns:
            List of vulnerability findings
        """
        # Determine language from extension
        lower_path = file_path.lower()
        is_python = lower_path.endswith(".py")
        is_java = lower_path.endswith(".java")
        is_js = lower_path.endswith((".js", ".ts"))
        is_php = lower_path.endswith(".php")

        if is_python:
            return self._analyze_python(file_content, file_path)
        elif is_java or is_js or is_php:
            return self._analyze_generic(file_content, file_path, language="java" if is_java else ("javascript" if is_js else "php"))
        else:
            return []

    def _analyze_python(self, file_content: str, file_path: str) -> List[Dict]:
        """Original Bandit + AST path for Python files."""
        # Step 1: Run bandit
        bandit_output = self.run_bandit(file_path)

        # Step 2: For each finding, enrich with function context
        findings = []
        for result in bandit_output["results"]:

            # Get function context from AST
            context = self.extract_function_context(file_path, result["line_number"])

            # Assemble the finding dict — map Bandit fields to your schema
            finding = {
                "finding_id": f"find_{result['test_id']}_{result['line_number']}",
                "source_file": {
                    "path": file_path,
                    "language": "python",
                    "loc": bandit_output["metrics"]["_totals"]["loc"]
                },
                "location": {
                    "line_start": result["line_number"],
                    "function": context["function_name"],
                    "context_lines": {
                        "vulnerable": result["code"]
                    }
                },
                "vulnerability": {
                    "cwe_id": f"CWE-{result['issue_cwe']['id']}",
                    "cwe_name": result["issue_text"],
                },
                "code_snippet": result["code"],
                "pipeline_state": {
                    "current_stage": "code_analyzer",
                    "agent_chain": ["code_analyzer"],
                    "code_analyzer": {
                        "static_analysis": {
                            "bandit": {
                                "test_id": result["test_id"],
                                "severity": result["issue_severity"],
                                "confidence": result["issue_confidence"]
                            }
                        },
                        "ast_analysis": {
                            "function_body": context["function_body"],
                            "parameters": context["parameters"]
                        }
                    }
                }
            }
            findings.append(finding)

        return findings

    def _analyze_generic(self, file_content: str, file_path: str, language: str = "java") -> List[Dict]:
        """Regex-based scanner for Java, JS, PHP files."""
        scan_output = self.run_java_scanner(file_content, file_path)

        findings = []
        for result in scan_output["results"]:
            context = self.extract_java_method_context(file_content, result["line_number"])

            finding = {
                "finding_id": f"find_{result['test_id']}_{result['line_number']}",
                "source_file": {
                    "path": file_path,
                    "language": language,
                    "loc": scan_output["metrics"]["_totals"]["loc"]
                },
                "location": {
                    "line_start": result["line_number"],
                    "function": context["function_name"],
                    "context_lines": {
                        "vulnerable": result["code"]
                    }
                },
                "vulnerability": {
                    "cwe_id": f"CWE-{result['issue_cwe']['id']}",
                    "cwe_name": result["issue_text"],
                },
                "code_snippet": result["code"],
                "pipeline_state": {
                    "current_stage": "code_analyzer",
                    "agent_chain": ["code_analyzer"],
                    "code_analyzer": {
                        "static_analysis": {
                            "bandit": {
                                "test_id": result["test_id"],
                                "severity": result["issue_severity"],
                                "confidence": result["issue_confidence"]
                            }
                        },
                        "ast_analysis": {
                            "function_body": context["function_body"],
                            "parameters": context["parameters"]
                        }
                    }
                }
            }
            findings.append(finding)

        return findings


# Module-level function for convenience
def analyze_file(file_path: str) -> List[Dict]:
    """
    Convenience wrapper to analyze a file without instantiating the class.

    Args:
        file_path: Path to Python file to analyze

    Returns:
        List of vulnerability findings
    """
    with open(file_path, 'r') as f:
        file_content = f.read()

    analyzer = CodeAnalyzer()
    return analyzer.analyze_file(file_content, file_path)