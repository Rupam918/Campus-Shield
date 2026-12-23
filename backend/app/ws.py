"""WebSocket fan-out. Sync (threadpool) code calls publish(); it is scheduled on the main event loop."""
import asyncio, json
from fastapi import WebSocket

class Hub:
    def __init__(self):
        self.channels: dict[str, set[WebSocket]] = {"events": set(), "alerts": set()}
        self.loop: asyncio.AbstractEventLoop | None = None

    async def connect(self, ch: str, ws: WebSocket):
        await ws.accept(); self.channels[ch].add(ws)

    def drop(self, ch: str, ws: WebSocket):
        self.channels[ch].discard(ws)

    async def _send(self, ch: str, msg: str):
        dead = []
        for ws in list(self.channels[ch]):
            try: await ws.send_text(msg)
            except Exception: dead.append(ws)
        for ws in dead: self.channels[ch].discard(ws)

    def publish(self, ch: str, payload: dict):
        if not self.loop or not self.channels[ch]: return
        msg = json.dumps(payload, default=str)
        try: asyncio.run_coroutine_threadsafe(self._send(ch, msg), self.loop)
        except RuntimeError: pass

hub = Hub()
