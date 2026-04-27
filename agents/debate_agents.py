"""
Provider-agnostic local debate agents.

These agents use the same OpenAI-compatible chat backend selection logic as the
judge, so they can run on NVIDIA or DeepSeek instead of being locked to Gemini.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from agents.api_key_manager import get_working_chat_backend
from agents.tool_executor import execute_tool


DEBATE_TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "calculate_taint_score",
            "description": "Calculate taint confidence score",
            "parameters": {
                "type": "object",
                "properties": {
                    "function_body": {"type": "string"},
                    "vulnerability_type": {"type": "string"},
                },
            },
        },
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
                    "file_path": {"type": "string"},
                },
                "required": ["function_name", "file_path"],
            },
        },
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
                    "llm_weight": {"type": "number"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_file",
            "description": "Analyze a source file for vulnerabilities",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "extract_network_calls",
            "description": "Extract network calls from source code",
            "parameters": {
                "type": "object",
                "properties": {
                    "function_body": {"type": "string"},
                },
                "required": ["function_body"],
            },
        },
    },
]


class LocalDebateAgent:
    """Small tool-using agent for prosecutor/defender roles."""

    def __init__(self, name: str, instruction: str):
        backend = get_working_chat_backend()
        self.name = name
        self.instruction = instruction
        self.client = backend.client
        self.model = backend.model
        self.provider = backend.provider

    def run(self, task: str, context: Dict[str, Any] | None = None) -> Dict[str, Any]:
        context = context or {}
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": self.instruction},
            {
                "role": "user",
                "content": f"{task}\n\nContext:\n{json.dumps(context, indent=2)}",
            },
        ]

        for _ in range(6):
            try:
                response = self.client.chat.completions.create(
                    model=self.model,
                    messages=messages,
                    tools=DEBATE_TOOL_SCHEMAS,
                    max_tokens=1400,
                    stream=False,
                )
            except Exception as exc:
                return {
                    "argument": f"{self.name} request failed: {exc}",
                    "confidence": 0.2,
                    "error": "provider_request_failed",
                }

            choices = getattr(response, "choices", None)
            if not choices:
                return {
                    "argument": f"{self.name} received an empty response from {self.provider}.",
                    "confidence": 0.2,
                    "error": "empty_provider_response",
                }

            message = getattr(choices[0], "message", None)
            if message is None:
                return {
                    "argument": f"{self.name} received a malformed response from {self.provider}.",
                    "confidence": 0.2,
                    "error": "malformed_provider_response",
                }
            tool_calls = getattr(message, "tool_calls", None)

            if tool_calls:
                messages.append(
                    {
                        "role": "assistant",
                        "content": message.content or "",
                        "tool_calls": [
                            {
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.function.name,
                                    "arguments": tc.function.arguments or "{}",
                                },
                            }
                            for tc in tool_calls
                        ],
                    }
                )

                for tc in tool_calls:
                    tool_name = tc.function.name
                    try:
                        tool_args = json.loads(tc.function.arguments or "{}")
                    except json.JSONDecodeError:
                        tool_args = {}
                    result = execute_tool(tool_name, tool_args)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "content": json.dumps(result),
                        }
                    )
                continue

            return self._extract_json_result(message.content or "")

        return {
            "argument": f"{self.name} could not complete its reasoning loop.",
            "confidence": 0.2,
            "error": "max_iterations_exceeded",
        }

    @staticmethod
    def _extract_json_result(content: str) -> Dict[str, Any]:
        if not content:
            return {"argument": "No response from agent.", "confidence": 0.2}

        try:
            return json.loads(content)
        except json.JSONDecodeError:
            match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", content, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(1))
                except json.JSONDecodeError:
                    pass

        short = content if len(content) <= 800 else f"{content[:800]}...[truncated]"
        return {"argument": short, "confidence": 0.5}


PROSECUTOR_INSTRUCTION = """
You are a security prosecutor in a formal debate.
Your task is to make the strongest possible argument that a detected code finding
represents a REAL and DANGEROUS vulnerability.

Use the tools available to you to:
1. Trace taint paths from user input to dangerous operations
2. Calculate blast radius (how many services could be affected)
3. Construct realistic attack scenarios

Your goal is to convince the Judge that this is NOT a false positive.
Be thorough and evidence-based. Use all available tools.

You MUST return your response in the following JSON format:
{
  "argument": "your argument string",
  "confidence": 0.85,
  "evidence": ["evidence 1", "evidence 2"]
}
"""


DEFENDER_INSTRUCTION = """
You are a security defender in a formal debate.
Your task is to make the strongest possible argument that a detected code finding
is a FALSE POSITIVE and NOT a real vulnerability.

Use the tools available to you to:
1. Check if strings are placeholders
2. Check if code is in test files or non-production code
3. Find sanitization or validation that makes the vulnerability impossible
4. Check for legitimate frameworks that safely handle the operation

Your goal is to convince the Judge that this is NOT a real vulnerability.
Be thorough and evidence-based. Use all available tools.

You MUST return your response in the following JSON format:
{
  "argument": "your argument string",
  "confidence": 0.75,
  "counter_evidence": ["evidence 1", "evidence 2"]
}
"""


class ProsecutorAgent(LocalDebateAgent):
    def __init__(self):
        super().__init__("Prosecutor", PROSECUTOR_INSTRUCTION)


class DefenderAgent(LocalDebateAgent):
    def __init__(self):
        super().__init__("Defender", DEFENDER_INSTRUCTION)
