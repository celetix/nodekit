"""Execute the exact packaged wait-only middleware without importing vLLM."""
from pathlib import Path
from types import SimpleNamespace
import asyncio
import unittest


class WaitOnlyDrain(unittest.IsolatedAsyncioTestCase):
    async def test_only_confirmed_pause_acknowledges_quiescence(self):
        recipe = (Path(__file__).resolve().parents[2] / 'image/nix/components/engine/vllm.nix').read_text()
        self.assertNotIn('VLLM_SERVER_DEV_MODE', recipe)
        self.assertIn('--middleware nodekit_drain.Drain', recipe)
        source = recipe.split('"$site/nodekit_drain.py" <<\'PY\'\n', 1)[1].split('\nPY\n', 1)[0]
        namespace = {}
        exec(compile(source, 'nodekit_drain.py', 'exec'), namespace)
        started, quiescent = asyncio.Event(), asyncio.Event()
        calls, replies = [], []

        async def pause_generation(**options):
            calls.append(options)
            started.set()
            await quiescent.wait()

        async def forward(scope, receive, send):
            calls.append(scope['path'])

        async def send(event):
            replies.append(event)

        app = SimpleNamespace(state=SimpleNamespace(engine_client=SimpleNamespace(pause_generation=pause_generation)))
        middleware = namespace['Drain'](forward)
        request = dict(type='http', path='/pause', method='POST', query_string=b'', app=app)
        await middleware(dict(request, path='/v1/chat/completions'), None, send)
        self.assertEqual(calls.pop(), '/v1/chat/completions')
        for bad in [dict(method='GET'), dict(query_string=b'mode=abort')]:
            await middleware(dict(request, **bad), None, send)
            self.assertEqual(replies[0]['status'], 400)
            self.assertFalse(calls)
            replies.clear()
        job = asyncio.create_task(middleware(request, None, send))
        await asyncio.wait_for(started.wait(), timeout=2)
        self.assertEqual(calls, [dict(mode='wait', clear_cache=True)])
        self.assertFalse(replies)
        quiescent.set()
        await asyncio.wait_for(job, timeout=2)
        self.assertEqual(replies[0]['status'], 204)
        self.assertEqual(replies[1]['body'], b'')
