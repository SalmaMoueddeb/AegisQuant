"""
Tool Executor - ADK compatible tools

Defines python functions with type hints and docstrings that can be passed
directly to google.adk.agents.Agent as tools.
"""

from typing import Dict, Any, List

from agents.code_analyzer import analyze_file as _analyze_file
from agents.math_scorer import (
    calculate_taint_confidence_score,
    calculate_shannon_entropy,
    calculate_blast_radius_score,
    calculate_final_risk_score,
    calculate_llm_weight,
    interpret_risk_level as _interpret_risk_level_scorer,
)
from agents.network_isolator import (
    generate_istio_policy,
    extract_network_calls as _extract_network_calls,
)


def analyze_file(path: str) -> Dict[str, Any]:
    """
    Analyze a file for vulnerabilities.
    
    Args:
        path: Path to the file to analyze.
    """
    return _analyze_file(path)

def calculate_entropy(text: str) -> Dict[str, float]:
    """
    Calculate Shannon entropy of a given text.
    
    Args:
        text: Text to calculate entropy for.
    """
    return {"entropy": calculate_shannon_entropy(text)}

def calculate_taint_score(function_body: str, vulnerability_type: str) -> Dict[str, float]:
    """
    Calculate taint confidence score for a code snippet.
    
    Args:
        function_body: Source code to analyze.
        vulnerability_type: Type of vulnerability (optional).
    """
    # Simplified assumption for existing wrapper
    taint_path_exists = len(function_body) > 10
    sanitization_rate = 0.0
    return {
        "taint_confidence_score": calculate_taint_confidence_score(
            taint_path_exists=taint_path_exists,
            sanitization_rate=sanitization_rate
        )
    }

def calculate_blast_radius(function_name: str, file_path: str) -> Dict[str, float]:
    """
    Estimate blast radius score for a vulnerable function.
    
    Args:
        function_name: Name of vulnerable function.
        file_path: Path to vulnerable file.
    """
    reachable_services = 2  # Dummy logic to mimic old args wrapper
    data_sensitivity_weight = 1.0
    return {
        "blast_radius_score": calculate_blast_radius_score(
            reachable_services=reachable_services,
            data_sensitivity_weight=data_sensitivity_weight
        )
    }

def calculate_risk_score(
    cvss_base: float,
    taint_confidence_score: float,
    blast_radius_score: float,
    llm_weight: float
) -> Dict[str, float]:
    """
    Calculate final risk score for a finding.
    
    Args:
        cvss_base: CVSS base score.
        taint_confidence_score: Taint confidence score.
        blast_radius_score: Blast radius score.
        llm_weight: LLM confidence weight.
    """
    return {
        "final_risk_score": calculate_final_risk_score(
            cvss_base=cvss_base,
            taint_confidence_score=taint_confidence_score,
            blast_radius_score=blast_radius_score,
            llm_weight=llm_weight
        )
    }

def extract_network_calls(function_body: str) -> Dict[str, List[Any]]:
    """
    Extract network calls from source code to assess blast radius.
    
    Args:
        function_body: Source code to analyze.
    """
    return {
        "network_calls": _extract_network_calls(
            function_body=function_body,
            findings=[]
        )
    }

def interpret_risk_level(risk_score: float) -> Dict[str, str]:
    """
    Interpret what a risk score means in human-readable terms.

    Args:
        risk_score: Numeric risk score to interpret.
    """
    risk_level, recommended_action = _interpret_risk_level_scorer(risk_score)
    return {"risk_level": risk_level, "recommended_action": recommended_action}


# Tool registry — maps tool name strings to callable functions
_TOOL_REGISTRY: Dict[str, Any] = {
    "analyze_file": analyze_file,
    "calculate_entropy": calculate_entropy,
    "calculate_taint_score": calculate_taint_score,
    "calculate_blast_radius": calculate_blast_radius,
    "calculate_risk_score": calculate_risk_score,
    "extract_network_calls": extract_network_calls,
    "interpret_risk_level": interpret_risk_level,
}


def execute_tool(tool_name: str, tool_args: Dict[str, Any]) -> Any:
    """
    Dispatch a tool call by name with the given arguments.

    Called by JudgeAgent, ProsecutorAgent, and DefenderAgent during
    their agentic loops when the LLM requests a tool call.

    Args:
        tool_name: Name of the tool to execute.
        tool_args: Arguments to pass to the tool.

    Returns:
        Tool result dict, or an error dict if the tool is unknown.
    """
    tool_fn = _TOOL_REGISTRY.get(tool_name)
    if tool_fn is None:
        return {"error": f"Unknown tool: '{tool_name}'. Available: {list(_TOOL_REGISTRY.keys())}"}
    try:
        normalized_args = dict(tool_args or {})
        if tool_name == "calculate_taint_score":
            normalized_args.setdefault("function_body", "")
            normalized_args.setdefault("vulnerability_type", "")
        elif tool_name == "calculate_risk_score":
            normalized_args.setdefault("cvss_base", 5.0)
            normalized_args.setdefault("taint_confidence_score", 0.0)
            normalized_args.setdefault("blast_radius_score", 0.0)
            normalized_args.setdefault("llm_weight", 1.0)
        return tool_fn(**normalized_args)
    except Exception as e:
        return {"error": f"Tool '{tool_name}' raised an exception: {e}"}


# Export the list of tools for the Prosecutor
PROSECUTOR_TOOLS = [
    calculate_taint_score,
    calculate_blast_radius,
    calculate_risk_score,
    analyze_file,
    extract_network_calls
]

# Export the list of tools for the Defender
DEFENDER_TOOLS = [
    calculate_taint_score,
    calculate_blast_radius,
    calculate_risk_score,
    analyze_file,
    extract_network_calls
]
