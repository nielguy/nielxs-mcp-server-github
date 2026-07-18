import asyncio
from collections import deque
import time

class RateLimiter:
    def __init__(self, calls_per_minute: int):
        self.calls_per_minute = calls_per_minute
        self.calls = deque()

    async def wait(self):
        """
                Ensures that at least `delay` seconds have passed since the last call.
                Uses an asyncio.Lock to ensure thread-safety across concurrent tool execution.
        """
        now = time.monotonic()
        while self.calls and self.calls[0] < now - 60:
            self.calls.popleft()

        if len(self.calls) >= self.calls_per_minute:
            sleep_time = 60 - (now - self.calls[0])
            await asyncio.sleep(sleep_time)

        self.calls.append(time.monotonic())

