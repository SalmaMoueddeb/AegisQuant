"""
Debate Coordinator - Local ping-pong debate orchestrator.

Runs the prosecutor and defender locally using provider-agnostic chat backends
selected by agents.api_key_manager instead of Google ADK/Gemini-only agents.
"""

from typing import Dict, Any
import json

from agents.debate_agents import ProsecutorAgent, DefenderAgent
from agents.judge_agent import JudgeAgent


class DebateCoordinator:
    """Orchestrates the prosecutor/defender ping-pong debate."""

    def __init__(self):
        self.judge = JudgeAgent()
        self.prosecutor = ProsecutorAgent()
        self.defender = DefenderAgent()

    def _normalize_agent_response(self, response: Dict[str, Any]) -> Dict[str, Any]:
        if not response:
            return {"argument": "No response from agent.", "confidence": 0.2}

        if response.get("error"):
            return {
                "argument": response.get("argument", "Agent request failed."),
                "confidence": response.get("confidence", 0.2),
                "error": response["error"],
            }

        if "argument" not in response:
            text = response.get("text") or json.dumps(response)
            return {"argument": text, "confidence": response.get("confidence", 0.5)}

        return response

    def run_ping_pong_debate(
        self,
        finding: Dict[str, Any],
        math_scores: Dict[str, float],
        max_rounds: int = 3,
    ) -> Dict[str, Any]:
        transcript = []

        cwe = finding.get("vulnerability", {}).get("cwe_id", "UNKNOWN")
        code = finding.get("location", {}).get("context_lines", {}).get("vulnerable", "")
        func = finding.get("location", {}).get("function", "unknown")
        filepath = finding.get("source_file", {}).get("path", "unknown")

        print(f"\n[DEBATE] Starting local ping-pong debate on {cwe}")
        print(
            f"  [Backends] Prosecutor={self.prosecutor.provider}:{self.prosecutor.model} | "
            f"Defender={self.defender.provider}:{self.defender.model}"
        )

        context_pros = {
            "cwe": cwe,
            "function": func,
            "file_path": filepath,
            "code_snippet": code,
            "taint_confidence_score": math_scores.get("taint_confidence_score", 0.0),
            "blast_radius_score": math_scores.get("blast_radius_score", 0.0),
        }
        context_def = {
            "cwe": cwe,
            "function": func,
            "file_path": filepath,
            "code_snippet": code,
            "taint_confidence_score": math_scores.get("taint_confidence_score", 0.0),
            "entropy": math_scores.get("entropy", 0.0),
        }

        print("  [Round 0] Opening statements...")
        pros_opening = self._normalize_agent_response(
            self.prosecutor.run(
                f"Finding: {cwe} in function {func}. Make a strong opening argument that this IS a real vulnerability.",
                context_pros,
            )
        )
        def_opening = self._normalize_agent_response(
            self.defender.run(
                f"Finding: {cwe} in {filepath}. Make a strong opening argument that this is a FALSE POSITIVE.",
                context_def,
            )
        )

        transcript.append(
            {
                "round": 0,
                "prosecutor": pros_opening,
                "defender": def_opening,
            }
        )

        print(f"\n     PROSECUTOR: {pros_opening.get('argument', '[no argument]')}")
        print(f"    Confidence: {pros_opening.get('confidence', 0.5):.2f}")
        print(f"\n     DEFENDER: {def_opening.get('argument', '[no argument]')}")
        print(f"    Confidence: {def_opening.get('confidence', 0.5):.2f}")

        for round_num in range(1, max_rounds + 1):
            print(f"  [Round {round_num}] Mutual responses...")

            pro_response = self._normalize_agent_response(
                self.prosecutor.run(
                    "Counter the defender's previous argument and strengthen the case that this is a real vulnerability.",
                    {
                        "cwe": cwe,
                        "previous_defender_argument": transcript[-1]["defender"].get("argument", ""),
                        "math_scores": math_scores,
                    },
                )
            )
            def_response = self._normalize_agent_response(
                self.defender.run(
                    "Counter the prosecutor's previous argument and strengthen the case that this is a false positive.",
                    {
                        "cwe": cwe,
                        "previous_prosecutor_argument": pro_response.get("argument", ""),
                        "math_scores": math_scores,
                    },
                )
            )

            transcript.append(
                {
                    "round": round_num,
                    "prosecutor": pro_response,
                    "defender": def_response,
                }
            )

            print(f"\n     PROSECUTOR: {pro_response.get('argument', '[no argument]')}")
            print(f"    Confidence: {pro_response.get('confidence', 0.5):.2f}")
            print(f"\n     DEFENDER: {def_response.get('argument', '[no argument]')}")
            print(f"    Confidence: {def_response.get('confidence', 0.5):.2f}")

            confidence_diff = abs(
                pro_response.get("confidence", 0.5) - def_response.get("confidence", 0.5)
            )
            if confidence_diff > 0.7:
                print(f"    -> Early exit: confidence diff = {confidence_diff:.2f} (>0.7)")
                break

        print("  [Judge] Applying mathematical formula...")
        verdict = self.judge.decide(
            transcript=transcript,
            finding=finding,
            math_scores=math_scores,
        )

        print(f"\n    Verdict: {verdict['verdict']}")
        print(f"    Ratio:   {verdict['verdict_ratio']:.2f}")
        if verdict.get("explanation"):
            print(f"    Explanation: {verdict['explanation']}")

        return {"transcript": transcript, "verdict": verdict}


def run_ping_pong_debate(
    finding: Dict[str, Any],
    math_scores: Dict[str, float],
    max_rounds: int = 3,
) -> Dict[str, Any]:
    coordinator = DebateCoordinator()
    return coordinator.run_ping_pong_debate(finding, math_scores, max_rounds)
