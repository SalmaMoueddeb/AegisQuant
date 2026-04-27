"""
Math Scorer - Stage 2 of SentinelAgents pipeline

Implements four deterministic mathematical formulas for scoring vulnerabilities:
1. Taint Confidence Score (TCS) - measures untrusted data flow to dangerous operations
2. Shannon Entropy Score (ES) - determines if a string is a real secret or placeholder
3. Blast Radius Score (BRS) - measures potential attack propagation
4. Final Risk Score (FRS) - master formula combining all signals
"""

import math
from typing import Dict, List, Optional, Tuple


def calculate_taint_confidence_score(
    taint_path_exists: bool,
    sanitization_rate: float
) -> float:
    """
    Formula 1 - Taint Confidence Score (TCS)

    Measures how completely untrusted data flows to a dangerous operation.

    TCS = path_exists × (1 - sanitization_rate)

    Args:
        taint_path_exists: 1 if taint path exists, 0 otherwise
        sanitization_rate: sanitizing_functions / total_path_steps

    Returns:
        TCS score (0.0 to 1.0)
    """
    path_value = 1.0 if taint_path_exists else 0.0
    return path_value * (1.0 - sanitization_rate)


def calculate_shannon_entropy(text: str) -> float:
    """
    Formula 2 - Shannon Entropy Score (ES)

    Determines if a string is a real secret or placeholder using information theory.

    H = -Σ p(x) × log₂(p(x)) for each unique character x

    Thresholds (empirically validated):
        H > 3.5  → likely real secret
        H > 2.5  → ambiguous, review required
        H < 2.5  → likely placeholder

    Args:
        text: String to analyze

    Returns:
        Shannon entropy value
    """
    if not text or len(text) == 0:
        return 0.0

    # Count frequency of each character
    char_freq = {}
    for char in text:
        char_freq[char] = char_freq.get(char, 0) + 1

    # Calculate probabilities and entropy
    entropy = 0.0
    length = len(text)
    for freq in char_freq.values():
        p = freq / length
        entropy -= p * math.log2(p)

    return entropy


def calculate_blast_radius_score(
    reachable_services: int,
    data_sensitivity_weight: float
) -> float:
    """
    Formula 3 - Blast Radius Score (BRS)

    Measures potential attack propagation using logarithmic scaling.

    BRS = log(1 + N) × W

    Args:
        reachable_services: Number of internal services reachable from vulnerable function
        data_sensitivity_weight:
            public=1.0, internal=2.0, PII=3.0, payment/secrets=4.0

    Returns:
        BRS score
    """
    return math.log(1 + reachable_services) * data_sensitivity_weight


def calculate_final_risk_score(
    cvss_base: float,
    taint_confidence_score: float,
    blast_radius_score: float,
    llm_weight: float
) -> float:
    """
    Formula 4 - Final Risk Score (FRS)

    Master formula combining all signals.

    FRS = CVSS_base × TCS × BRS × LLM_weight

    Args:
        cvss_base: CVSS base score (e.g., 9.0 for CWE-89)
        taint_confidence_score: TCS from formula 1
        blast_radius_score: BRS from formula 3
        llm_weight: LLM confidence weight

    Returns:
        Final risk score
    """
    return cvss_base * taint_confidence_score * blast_radius_score * llm_weight


def calculate_llm_weight(
    prosecution_confidence: float,
    defense_confidence: float,
    is_confirmed: bool
) -> float:
    """
    Calculate LLM weight modifier based on debate confidence.

    Weight thresholds:
        confirmed + confidence ≥ 0.9  → 1.2  (boost: strong agreement)
        confirmed + confidence ≥ 0.7  → 1.0  (neutral)
        confirmed + confidence < 0.7  → 0.8  (penalty: LLM uncertain)
        not confirmed                 → 0.2  (strong suppression)

    Args:
        prosecution_confidence: Prosecutor's confidence (0.0-1.0)
        defense_confidence: Defender's confidence (0.0-1.0)
        is_confirmed: Whether finding is confirmed

    Returns:
        LLM weight modifier (0.2 to 1.2)
    """
    if not is_confirmed:
        return 0.2

    combined_confidence = prosecution_confidence + defense_confidence

    if combined_confidence >= 0.9:
        return 1.2
    elif combined_confidence >= 0.7:
        return 1.0
    else:
        return 0.8


def interpret_risk_level(frs: float) -> Tuple[str, str]:
    """
    Interpret Final Risk Score as risk level and recommended action.

    Risk thresholds (from Coverity/Metricon research):
        FRS > 15.0  → CRITICAL — block merge + isolate immediately
        FRS > 7.0   → HIGH     — block merge + generate policy
        FRS > 2.0   → MEDIUM   — review required
        FRS > 0.5   → LOW      — log and monitor
        FRS ≤ 0.5   → SECURE   — auto-merge

    Args:
        frs: Final Risk Score

    Returns:
        Tuple of (risk_level, recommended_action)
    """
    if frs > 15.0:
        return ("CRITICAL", "block merge + isolate immediately")
    elif frs > 7.0:
        return ("HIGH", "block merge + generate policy")
    elif frs > 2.0:
        return ("MEDIUM", "review required")
    elif frs > 0.5:
        return ("LOW", "log and monitor")
    else:
        return ("SECURE", "auto-merge")


def score_finding(finding: Dict) -> Dict:
    """
    Apply all mathematical scoring formulas to a finding.

    Args:
        finding: Finding dict from code analyzer

    Returns:
        Dict with all scores calculated
    """
    # Extract data from finding (structure to be determined by code_analyzer output)
    # This is a placeholder - actual implementation depends on data structure

    return {
        "taint_confidence_score": 0.0,
        "shannon_entropy_score": 0.0,
        "blast_radius_score": 0.0,
        "final_risk_score": 0.0,
        "risk_level": "LOW",
        "recommended_action": "log and monitor"
    }
