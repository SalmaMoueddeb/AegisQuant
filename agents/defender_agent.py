"""
Defender Agent - Ping-Pong Debate Participant

Makes arguments that a finding IS a false positive.
Uses tools to find evidence: placeholder patterns, test code, low entropy.
"""

from google.adk.agents import Agent
import os
from a2a.types import AgentCard, AgentCapabilities, TransportProtocol, AgentSkill
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
from agents.tool_executor import DEFENDER_TOOLS

DEFENDER_INSTRUCTION = """
You are a security defender in a formal debate.
Your task is to make the strongest possible argument that a detected code finding
is a FALSE POSITIVE and NOT a real vulnerability.

Use the tools available to you to:
1. Check if strings are placeholders (entropy < 2.5)
2. Check if code is in test files or non-production code
3. Find sanitization/validation that makes the vulnerability impossible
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

GEMINI_MODEL = os.getenv("SENTINEL_GEMINI_MODEL", "gemini-2.0-flash")

defender_agent = Agent(
    model=GEMINI_MODEL,
    name='defender_agent',
    instruction=DEFENDER_INSTRUCTION,
    tools=DEFENDER_TOOLS,
)

defender_agent_card = AgentCard(
    name='Defender Agent',
    url='http://localhost:10021',
    description='Argues that a finding is a false positive',
    version='1.0',
    capabilities=AgentCapabilities(streaming=True),
    default_input_modes=['text/plain'],
    default_output_modes=['application/json'],
    preferred_transport=TransportProtocol.jsonrpc,
    skills=[
        AgentSkill(
            id='defend_finding',
            name='Defend Finding',
            description='Makes an argument that a code finding is a false positive',
            tags=['security', 'vulnerability', 'defender'],
            examples=["Finding: CWE-89 in file tests/test_login.py..."],
        )
    ],
)

remote_defender_agent = RemoteA2aAgent(
    name='defend_finding',
    description='Makes an argument that a code finding is a false positive',
    agent_card=f'http://localhost:10021{AGENT_CARD_WELL_KNOWN_PATH}',
)
