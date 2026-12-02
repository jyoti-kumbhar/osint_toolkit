"""
Subprocess execution runner with timeout and live SSE streaming for OSINT Toolkit.
Enforces shell=False, argument lists, and timeout termination.
"""

import asyncio
import os
import sys
import time
from typing import AsyncGenerator
from app.core.schema import ResultStatus, ToolResult


async def execute_tool_process(
    cmd: list[str],
    tool_id: str,
    tool_name: str,
    user_input: str,
    timeout_seconds: int = 60,
    cwd: str | None = None,
) -> AsyncGenerator[dict, None]:
    """
    Executes a tool command as a subprocess without shell=True.
    Yields live SSE event dictionaries:
      {'type': 'log', 'data': line}
      {'type': 'error', 'data': line}
      {'type': 'complete', 'data': ToolResult}
    """
    start_time = time.time()
    raw_lines: list[str] = []
    errors: list[str] = []

    # Prepare minimal environment
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    # Replace python executable placeholder with current python interpreter
    resolved_cmd = []
    for arg in cmd:
        if arg == "python":
            resolved_cmd.append(sys.executable)
        else:
            resolved_cmd.append(arg)

    yield {"type": "log", "data": f"[*] Launching {tool_name} for target '{user_input}'..."}

    try:
        proc = await asyncio.create_subprocess_exec(
            *resolved_cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=env,
        )

        async def read_stream(stream, is_stderr: bool):
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip()
                raw_lines.append(text)
                if is_stderr:
                    errors.append(text)
                yield_data = {"type": "error" if is_stderr else "log", "data": text}
                return_queue.put_nowait(yield_data)

        return_queue: asyncio.Queue = asyncio.Queue()

        reader_tasks = [
            asyncio.create_task(read_stream(proc.stdout, False)),
            asyncio.create_task(read_stream(proc.stderr, True)),
        ]

        # Wait with timeout
        deadline = time.time() + timeout_seconds
        while proc.returncode is None:
            now = time.time()
            if now > deadline:
                proc.kill()
                await proc.wait()
                errors.append(f"Execution timed out after {timeout_seconds} seconds.")
                yield {"type": "error", "data": f"[!] Execution timed out after {timeout_seconds}s."}
                break

            if all(t.done() for t in reader_tasks):
                await proc.wait()
                break

            try:
                item = await asyncio.wait_for(return_queue.get(), timeout=0.1)
                yield item
            except asyncio.TimeoutError:
                if all(t.done() for t in reader_tasks) or (proc.returncode is not None and return_queue.empty()):
                    await proc.wait()
                    break

        await asyncio.gather(*reader_tasks, return_exceptions=True)

        # Drain remaining queue
        while not return_queue.empty():
            yield await return_queue.get()

        duration_ms = int((time.time() - start_time) * 1000)
        status = ResultStatus.TIMEOUT if now > deadline else (
            ResultStatus.SUCCESS if proc.returncode == 0 else ResultStatus.ERROR
        )

        result = ToolResult(
            tool_id=tool_id,
            tool_name=tool_name,
            input=user_input,
            status=status,
            duration_ms=duration_ms,
            raw="\n".join(raw_lines),
            errors=errors,
        )

        yield {"type": "complete", "data": result.model_dump()}

    except Exception as exc:
        duration_ms = int((time.time() - start_time) * 1000)
        err_msg = str(exc)
        yield {"type": "error", "data": f"[!] Subprocess error: {err_msg}"}
        result = ToolResult(
            tool_id=tool_id,
            tool_name=tool_name,
            input=user_input,
            status=ResultStatus.ERROR,
            duration_ms=duration_ms,
            raw="\n".join(raw_lines),
            errors=[err_msg],
        )
        yield {"type": "complete", "data": result.model_dump()}
