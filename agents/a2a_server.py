import sys
import asyncio
import logging
import threading
import time
import nest_asyncio
import uvicorn

# Targeted workaround for google-adk==1.9.0 compatibility with a2a-sdk==0.3.0
from a2a.client import client as real_client_module
from a2a.client.card_resolver import A2ACardResolver

class PatchedClientModule:
    def __init__(self, real_module) -> None:
        for attr in dir(real_module):
            if not attr.startswith('_'):
                setattr(self, attr, getattr(real_module, attr))
        self.A2ACardResolver = A2ACardResolver

patched_module = PatchedClientModule(real_client_module)
sys.modules['a2a.client.client'] = patched_module

from a2a.server.apps import A2AStarletteApplication
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.tasks import InMemoryTaskStore
from google.adk.a2a.executor.a2a_agent_executor import A2aAgentExecutor, A2aAgentExecutorConfig
from google.adk.artifacts import InMemoryArtifactService
from google.adk.memory.in_memory_memory_service import InMemoryMemoryService
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService

from agents.prosecutor_agent import prosecutor_agent, prosecutor_agent_card
from agents.defender_agent import defender_agent, defender_agent_card

def create_agent_a2a_server(agent, agent_card):
    """Create an A2A server for any ADK agent."""
    runner = Runner(
        app_name=agent.name,
        agent=agent,
        artifact_service=InMemoryArtifactService(),
        session_service=InMemorySessionService(),
        memory_service=InMemoryMemoryService(),
    )
    config = A2aAgentExecutorConfig()
    executor = A2aAgentExecutor(runner=runner, config=config)
    request_handler = DefaultRequestHandler(
        agent_executor=executor,
        task_store=InMemoryTaskStore(),
    )
    return A2AStarletteApplication(agent_card=agent_card, http_handler=request_handler)

nest_asyncio.apply()

async def run_agent_server(agent, agent_card, port) -> None:
    """Run a single agent server."""
    app = create_agent_a2a_server(agent, agent_card)
    config = uvicorn.Config(
        app.build(),
        host='127.0.0.1',
        port=port,
        log_level='warning',
        loop='none',
    )
    server = uvicorn.Server(config)
    await server.serve()

async def start_all_servers() -> None:
    """Start all servers in the same event loop."""
    tasks = [
        asyncio.create_task(run_agent_server(prosecutor_agent, prosecutor_agent_card, 10020)),
        asyncio.create_task(run_agent_server(defender_agent, defender_agent_card, 10021)),
    ]
    await asyncio.sleep(2)
    print("[OK] A2A Agent Servers Started (Prosecutor: 10020, Defender: 10021)")
    try:
        await asyncio.gather(*tasks)
    except KeyboardInterrupt:
        pass

def run_servers_in_background() -> None:
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    loop.run_until_complete(start_all_servers())

_server_thread = None

def start_servers_if_needed():
    global _server_thread
    if _server_thread is None or not _server_thread.is_alive():
        _server_thread = threading.Thread(target=run_servers_in_background, daemon=True)
        _server_thread.start()
        time.sleep(3)
