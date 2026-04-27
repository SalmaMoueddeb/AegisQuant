"""
Judge Agent - Ping-Pong Debate Final Verdict

Reads full debate transcript and applies the deterministic mathematical formula.
Uses a provider-agnostic OpenAI-compatible backend selected by api_key_manager.
"""

import json
from typing import Dict, List, Any

from agents.api_key_manager import get_working_chat_backend
from agents.tool_executor import execute_tool


class JudgeAgent:
    """Judge reads debate and applies deterministic verdict formula."""

    ROLE = """You are a Judge in a formal security vulnerability debate.

Your task is NOT to decide the verdict - the verdict is determined by mathematics.
Instead, you will:
1. Read the full debate transcript
2. Note the final confidence scores from both Prosecutor and Defender
3. Verify critical claims using the tools available to you
4. Write a plain-English explanation of the verdict (you cannot change it)

The mathematical formula is:
  prosecution_weight = prosecutor_confidence * TCS * (1 - placeholder_likelihood)
  defense_weight = defender_confidence * (1 - TCS) * placeholder_likelihood
  ratio = prosecution_weight / max(defense_weight, 0.001)

  if ratio > 2.0:   verdict = CONFIRMED
  elif ratio < 0.5: verdict = FALSE_POSITIVE
  else:             verdict = NEEDS_HUMAN_REVIEW

Your job is to explain WHY this verdict was reached, citing evidence from the debate
and your independent verification using tools.
"""

    TOOLS = [
        {
            "type": "function",
            "function": {
                "name": "calculate_taint_score",
                "description": "Calculate taint confidence score",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "function_body": {"type": "string"},
                        "vulnerability_type": {"type": "string"}
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "calculate_blast_radius",
                "description": "Estimate blast radius score",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "function_name": {"type": "string"},
                        "file_path": {"type": "string"}
                    },
                    "required": ["function_name", "file_path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "calculate_entropy",
                "description": "Calculate Shannon entropy of a string",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "text": {"type": "string"}
                    },
                    "required": ["text"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "calculate_risk_score",
                "description": "Calculate final risk score",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "cvss_base": {"type": "number"},
                        "taint_confidence_score": {"type": "number"},
                        "blast_radius_score": {"type": "number"},
                        "llm_weight": {"type": "number"}
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "analyze_file",
                "description": "Analyze a source file for vulnerabilities",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": {"type": "string"}
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "interpret_risk_level",
                "description": "Interpret what a risk score means",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "risk_score": {"type": "number"}
                    },
                    "required": ["risk_score"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "extract_network_calls",
                "description": "Extract network calls from source code",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "function_body": {"type": "string"}
                    },
                    "required": ["function_body"]
                }
            }
        }
    ]

    def __init__(self):
        self.name = "Judge"
        self.role = self.ROLE
        self.tools = self.TOOLS
        backend = get_working_chat_backend()
        self.client = backend.client
        self.model = backend.model
        self.provider = backend.provider

    def run(self, task: str, context: Dict[str, Any] = None) -> Dict[str, Any]:
        if context is None:
            context = {}

        messages = [
            {"role": "system", "content": self.role},
            {
                "role": "user",
                "content": f"{task}\n\nContext:\n{json.dumps(context, indent=2)}"
            }
        ]

        for _ in range(8):
            try:
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    tools=self.tools if self.tools else None,
                    max_tokens=4096,
                    stream=False
                )
            except Exception as exc:
                return {"error": f"Judge request failed: {exc}"}

            choices = getattr(response, "choices", None)
            if not choices:
                return {"error": f"Judge received an empty response from {self.provider}."}

            message = getattr(choices[0], "message", None)
            if message is None:
                return {"error": f"Judge received a malformed response from {self.provider}."}
            tool_calls = getattr(message, "tool_calls", None)

            if not tool_calls:
                return self._extract_final_answer(message.content or "")

            messages.append({
                "role": "assistant",
                "content": message.content or "",
                "tool_calls": [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments or "{}"
                        }
                    }
                    for tc in tool_calls
                ]
            })

            for tc in tool_calls:
                tool_name = tc.function.name
                args_str = tc.function.arguments or "{}"

                print(f"    [TOOL CALL] {tool_name}")
                print(f"    [TOOL ARGS] {args_str}")

                try:
                    tool_args = json.loads(args_str)
                    print(f"    [TOOL ARGS PARSED] {json.dumps(tool_args, indent=6)}")
                except json.JSONDecodeError as e:
                    print(f"    [WARN] Bad args for {tool_name}: {repr(args_str)} - {e}")
                    tool_args = {}

                result = execute_tool(tool_name, tool_args)
                print(f"    [TOOL RESULT] {result}")

                messages.append({
                    "role": "tool",
                    "tool_call_id": tc.id,
                    "content": json.dumps(result)
                })

        return {"error": "Judge agent exceeded max reasoning iterations."}

    @staticmethod
    def _extract_final_answer(content: str) -> Dict[str, Any]:
        if not content:
            return {"error": "No response content"}

        try:
            return json.loads(content)
        except json.JSONDecodeError:
            return {"text": content}

    def decide(
        self,
        transcript: List[Dict[str, Any]],
        finding: Dict[str, Any],
        math_scores: Dict[str, float]
    ) -> Dict[str, Any]:
        last_round = transcript[-1]
        prosecutor_confidence = last_round.get("prosecutor", {}).get("confidence", 0.5)
        defender_confidence = last_round.get("defender", {}).get("confidence", 0.5)

        tcs = math_scores.get("taint_confidence_score", 0.5)
        entropy = math_scores.get("entropy", 0.0)
        if entropy < 2.5:
            placeholder_likelihood = 0.8
        elif entropy < 3.5:
            placeholder_likelihood = 0.5
        else:
            placeholder_likelihood = 0.1

        prosecution_weight = prosecutor_confidence * tcs * (1.0 - placeholder_likelihood)
        defense_weight = defender_confidence * (1.0 - tcs) * placeholder_likelihood
        ratio = prosecution_weight / max(defense_weight, 0.001)

        if ratio > 2.0:
            mathematical_verdict = "CONFIRMED"
        elif ratio < 0.5:
            mathematical_verdict = "FALSE_POSITIVE"
        else:
            mathematical_verdict = "NEEDS_HUMAN_REVIEW"

        cwe = finding.get("vulnerability", {}).get("cwe_id", "UNKNOWN")
        code = finding.get("location", {}).get("context_lines", {}).get("vulnerable", "")

        task = f"""You are the Judge. The mathematical formula has determined the verdict is: {mathematical_verdict}

Debate Summary:
- Prosecutor confidence: {prosecutor_confidence:.2f}
- Defender confidence: {defender_confidence:.2f}
- Verdict ratio: {ratio:.2f}
- Taint Confidence Score (TCS): {tcs:.2f}
- Placeholder likelihood: {placeholder_likelihood:.2f}

Write a professional, plain-English explanation of why this verdict was reached.
Cite specific evidence from the debate transcript and the mathematical formula.

Your explanation CANNOT change the verdict. You are explaining the reasoning, not deciding.

Return in this exact JSON format:
{{
  "explanation": "Your professional explanation of this verdict"
}}
"""

        context = {
            "cwe": cwe,
            "code_snippet": code,
            "prosecution_confidence": prosecutor_confidence,
            "defender_confidence": defender_confidence,
            "verdict_ratio": ratio,
            "tcs": tcs,
            "placeholder_likelihood": placeholder_likelihood,
            "debate_transcript": transcript
        }

        llm_response = self.run(task, context)
        explanation = llm_response.get("explanation", "")

        return {
            "verdict": mathematical_verdict,
            "verdict_ratio": round(ratio, 2),
            "explanation": explanation,
            "prosecutor_confidence": round(prosecutor_confidence, 2),
            "defender_confidence": round(defender_confidence, 2),
            "prosecution_weight": round(prosecution_weight, 2),
            "defense_weight": round(defense_weight, 2),
            "taint_confidence_score": round(tcs, 2),
            "placeholder_likelihood": round(placeholder_likelihood, 2)
        }
