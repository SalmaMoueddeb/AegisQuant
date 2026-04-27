"""
Prosecutor Agent - Ping-Pong Debate Participant

Makes arguments that a finding IS a real vulnerability.
Gathers evidence using tools: taint paths, blast radius, attack scenarios.
"""

from google.adk.agents import Agent
import os
from a2a.types import AgentCard, AgentCapabilities, TransportProtocol, AgentSkill
from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
from agents.tool_executor import PROSECUTOR_TOOLS

PROSECUTOR_INSTRUCTION = """
You are a security prosecutor in a formal debate.
Your task is to make the strongest possible argument that a detected code finding
represents a REAL and DANGEROUS vulnerability.

Use the tools available to you to:
1. Trace taint paths from user input to dangerous operations
2. Calculate blast radius (how many services could be affected)
3. Look up CVSS scores for the CWE
4. Construct realistic attack scenarios

Your goal is to convince the Judge that this is NOT a false positive.
Be thorough and evidence-based. Use all available tools.

You MUST return your response in the following JSON format:
{
    "argument": "your argument string",
    "confidence": 0.85,
    "evidence": ["evidence 1", "evidence 2"]
}
"""

GEMINI_MODEL = os.getenv("SENTINEL_GEMINI_MODEL", "gemini-2.0-flash")

prosecutor_agent = Agent(
    model=GEMINI_MODEL,
    name='prosecutor_agent',
    instruction=PROSECUTOR_INSTRUCTION,
    tools=PROSECUTOR_TOOLS,
)

prosecutor_agent_card = AgentCard(
    name='Prosecutor Agent',
    url='http://localhost:10020',
    description='Argues that a finding is a real vulnerability',
    version='1.0',
    capabilities=AgentCapabilities(streaming=True),
    default_input_modes=['text/plain'],
    default_output_modes=['application/json'],
    preferred_transport=TransportProtocol.jsonrpc,
    skills=[
        AgentSkill(
            id='prosecute_finding',
            name='Prosecute Finding',
            description='Makes an argument that a code finding is a real vulnerability',
            tags=['security', 'vulnerability', 'prosecutor'],
            examples=["Finding: CWE-89 in function login..."],
        )
    ],
)

remote_prosecutor_agent = RemoteA2aAgent(
    name='prosecute_finding',
    description='Makes an argument that a code finding is a real vulnerability',
    agent_card=f'http://localhost:10020{AGENT_CARD_WELL_KNOWN_PATH}',
)
