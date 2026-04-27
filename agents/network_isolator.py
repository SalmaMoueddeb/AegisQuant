"""
Network Isolator - Stage 5 of SentinelAgents pipeline

Generates Istio AuthorizationPolicy YAML files to contain breaches.

This unique feature automatically creates network firewall rules (Istio policies)
from detected vulnerabilities, closing the gap between "we found a problem"
and "we stopped the attack."
"""

import json
import os
import re
from typing import Dict, List, Optional
from pathlib import Path
from urllib.parse import urlparse


DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "postgres": 5432,
    "postgresql": 5432,
    "mysql": 3306,
    "redis": 6379,
    "mongodb": 27017,
    "mongodb+srv": 27017,
}


def _normalize_protocol(scheme: str) -> str:
    scheme = (scheme or "").lower()
    if scheme in {"postgres", "postgresql"}:
        return "postgresql"
    return scheme or "tcp"


def _extract_text_sources(function_body: str, findings: List[Dict]) -> str:
    chunks = [function_body or ""]
    for finding in findings or []:
        chunks.append(finding.get("code_snippet", ""))
        chunks.append(
            finding.get("pipeline_state", {})
            .get("code_analyzer", {})
            .get("ast_analysis", {})
            .get("function_body", "")
        )
    return "\n".join([c for c in chunks if c])


def _service_name_from_path(path: str) -> str:
    base = os.path.splitext(os.path.basename(path or "unknown"))[0].lower()
    sanitized = re.sub(r"[^a-z0-9-]+", "-", base).strip("-")
    return sanitized or "unknown"


def extract_network_calls(function_body: str, findings: List[Dict]) -> List[Dict]:
    """
    Extract network calls from function body.

    Args:
        function_body: Source code of vulnerable function
        findings: List of findings

    Returns:
        List of network calls with hosts and ports
    """
    text = _extract_text_sources(function_body, findings)
    if not text.strip():
        return []

    calls = []
    seen = set()

    # Full URLs such as http://service:8080, postgresql://user:pass@db:5432, redis://:pass@redis:6379/0
    url_pattern = re.compile(
        r"(?P<url>(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://[^\s\"']+)",
        flags=re.IGNORECASE,
    )
    for match in url_pattern.finditer(text):
        raw_url = match.group("url")
        try:
            parsed = urlparse(raw_url)
        except ValueError:
            continue
        host = parsed.hostname
        if not host:
            continue
        protocol = _normalize_protocol(parsed.scheme)
        port = parsed.port or DEFAULT_PORTS.get(parsed.scheme.lower(), 0)
        if not port:
            continue
        key = (host.lower(), int(port), protocol)
        if key in seen:
            continue
        seen.add(key)
        calls.append({"host": host, "port": int(port), "protocol": protocol})

    # Host:port literals that may appear without a scheme.
    host_port_pattern = re.compile(
        r"(?P<host>[a-zA-Z0-9._-]+(?:\.internal|\.svc(?:\.cluster\.local)?|\.prod|\.local|internal-db|payment-service|inventory-service|ml-model-service)[a-zA-Z0-9._-]*)[:/](?P<port>\d{2,5})"
    )
    for match in host_port_pattern.finditer(text):
        host = match.group("host")
        port = int(match.group("port"))
        protocol = "tcp"
        key = (host.lower(), port, protocol)
        if key in seen:
            continue
        seen.add(key)
        calls.append({"host": host, "port": port, "protocol": protocol})

    return calls


def generate_istio_policy(
    vulnerable_service: str,
    cwe_id: str,
    network_calls: List[Dict],
    risk_score: float,
    risk_level: str,
    verdict_ratio: float
) -> Dict:
    """
    Generate Istio AuthorizationPolicy YAML structure.

    Example output for CWE-89 in api_service.py:
        apiVersion: security.istio.io/v1beta1
        kind: AuthorizationPolicy
        metadata:
          name: sentinelagents-api-service-cwe89
          annotations:
            sentinelagents/risk-score: "44.9"
            sentinelagents/risk-level: "CRITICAL"
            sentinelagents/verdict-ratio: "8.4"
        spec:
          selector:
            matchLabels:
              app: api-service-service
          action: DENY
          rules:
          - to:
            - operation:
                hosts: ["http://internal-db:5432"]
                ports: ["5432"]

    Args:
        vulnerable_service: Name of vulnerable service (e.g., "api-service")
        cwe_id: CWE identifier (e.g., "CWE-89")
        network_calls: List of network calls to restrict
        risk_score: Final Risk Score
        risk_level: Risk level (CRITICAL, HIGH, etc.)
        verdict_ratio: Judge's verdict ratio

    Returns:
        Dict with Istio AuthorizationPolicy structure
    """
    # Extract CWE number
    cwe_number = cwe_id.split("-")[-1] if "-" in cwe_id else cwe_id.lower()

    # Extract service name from path.
    service_name = _service_name_from_path(vulnerable_service)

    # Format host strings
    hosts = []
    ports_set = set()
    for call in network_calls:
        host = call.get("host", "unknown")
        port = call.get("port", "unknown")
        hosts.append(f"{host}:{port}")

        ports_set.add(str(port))

    ports = list(ports_set)

    # Build authorization policy
    policy = {
        "apiVersion": "security.istio.io/v1beta1",
        "kind": "AuthorizationPolicy",
        "metadata": {
            "name": f"sentinelagents-{service_name}-cwe{cwe_number}",
            "annotations": {
                "sentinelagents/risk-score": str(round(risk_score, 1)),
                "sentinelagents/risk-level": risk_level,
                "sentinelagents/verdict-ratio": str(round(verdict_ratio, 1))
            }
        },
        "spec": {
            "selector": {
                "matchLabels": {
                    "app": f"{service_name}-service"
                }
            },
            "action": "DENY",
            "rules": [
                {
                    "to": [
                        {
                            "operation": {
                                "hosts": hosts,
                                "ports": ports
                            }
                        }
                    ]
                }
            ]
        }
    }

    return policy


def generate_istio_yaml(policy_dict: Dict) -> str:
    """
    Convert policy dict to YAML format.

    Args:
        policy_dict: AuthorizationPolicy dict

    Returns:
        YAML string
    """
    # Simple YAML generation (a production system would use yaml library)
    yaml_lines = []

    yaml_lines.append("apiVersion: security.istio.io/v1beta1")
    yaml_lines.append("kind: AuthorizationPolicy")
    yaml_lines.append("metadata:")
    yaml_lines.append(f"  name: {policy_dict['metadata']['name']}")
    yaml_lines.append("  annotations:")

    for key, value in policy_dict["metadata"]["annotations"].items():
        yaml_lines.append(f"    {key}: \"{value}\"")

    yaml_lines.append("spec:")
    yaml_lines.append("  selector:")
    yaml_lines.append("    matchLabels:")

    for key, value in policy_dict["spec"]["selector"]["matchLabels"].items():
        yaml_lines.append(f"      {key}: {value}")

    yaml_lines.append(f"  action: {policy_dict['spec']['action']}")
    yaml_lines.append("  rules:")
    yaml_lines.append("  - to:")
    yaml_lines.append("    - operation:")
    yaml_lines.append("        hosts:")

    for host in policy_dict["spec"]["rules"][0]["to"][0]["operation"]["hosts"]:
        yaml_lines.append(f"        - \"{host}\"")

    yaml_lines.append("        ports:")

    for port in policy_dict["spec"]["rules"][0]["to"][0]["operation"]["ports"]:
        yaml_lines.append(f"        - \"{port}\"")

    return "\n".join(yaml_lines)


def generate_network_policy(finding: Dict, risk_score: float, risk_level: str, verdict_ratio: float) -> Optional[str]:
    """
    Generate network isolation policy for a confirmed finding.

    Only generates policies for HIGH and CRITICAL findings.

    Args:
        finding: Finding dict from pipeline
        risk_score: Final Risk Score
        risk_level: Risk level from math scorer
        verdict_ratio: Verdict ratio from debate

    Returns:
        YAML string or None if policy not needed
    """
    # Only generate policies for HIGH and CRITICAL findings
    if risk_level not in ["HIGH", "CRITICAL"]:
        return None

    vulnerable_service = finding.get("file") or finding.get("source_file", {}).get("path", "unknown")
    cwe_id = finding.get("vulnerability", {}).get("cwe_id", "UNKNOWN")

    # Extract network calls (placeholder)
    function_body = finding.get("pipeline_state", {}).get("code_analyzer", {}).get(
        "ast_analysis", {}
    ).get("function_body", "")
    network_calls = extract_network_calls(function_body, [finding])
    if not network_calls:
        return None

    # Generate policy
    policy_dict = generate_istio_policy(
        vulnerable_service,
        cwe_id,
        network_calls,
        risk_score,
        risk_level,
        verdict_ratio
    )

    # Convert to YAML
    yaml_string = generate_istio_yaml(policy_dict)

    return yaml_string


def save_policies(findings: List[Dict], output_dir: str = "outputs/policies") -> List[str]:
    """
    Save all generated policies to disk.

    Args:
        findings: List of analyzed findings
        output_dir: Directory to save YAML files

    Returns:
        List of saved file paths
    """
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    saved_files = []

    for finding in findings:
        # Prefer already computed policy from pipeline stage output to avoid
        # losing context when findings are enriched/transformed.
        yaml_content = (
            finding.get("pipeline_state", {})
            .get("network_policy")
        )

        if not yaml_content:
            risk_score = finding.get("risk_score", 0.0)
            risk_level = finding.get("severity", "LOW")
            verdict_ratio = finding.get("verdict_ratio", 1.0)
            yaml_content = generate_network_policy(finding, risk_score, risk_level, verdict_ratio)

        if yaml_content:
            # Generate filename
            raw_path = finding.get("file") or finding.get("source_file", {}).get("path", "unknown")
            vulnerable_service = _service_name_from_path(raw_path)
            cwe_id = finding.get("vulnerability", {}).get("cwe_id", "unknown").lower().replace("-", "")
            filename = f"{vulnerable_service}_{cwe_id}.yaml"
            filepath = os.path.join(output_dir, filename)

            # Save to disk
            with open(filepath, "w") as f:
                f.write(yaml_content)

            saved_files.append(filepath)

    return saved_files
