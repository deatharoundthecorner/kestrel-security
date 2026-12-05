from __future__ import annotations

import asyncio
import os
import signal
import subprocess


async def spawn(argv, *, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE):
    options = {"stdout": stdout, "stderr": stderr}
    if os.name == "nt":
        options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        options["start_new_session"] = True
    return await asyncio.create_subprocess_exec(*argv, **options)


async def terminate(proc, grace: float = 2.0) -> None:
    if proc.returncode is not None:
        return
    try:
        if os.name == "nt":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError, ValueError):
        try:
            proc.terminate()
        except ProcessLookupError:
            return
    try:
        await asyncio.wait_for(proc.wait(), timeout=grace)
        return
    except asyncio.TimeoutError:
        pass
    if os.name == "nt":
        try:
            tree_kill = await asyncio.create_subprocess_exec(
                "taskkill.exe", "/PID", str(proc.pid), "/T", "/F",
                stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(tree_kill.wait(), timeout=grace)
        except (OSError, asyncio.TimeoutError):
            pass
        if proc.returncode is not None:
            return
    try:
        if os.name == "nt":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, ProcessLookupError):
        pass
    await proc.wait()


async def communicate(proc, timeout: float):
    task = asyncio.create_task(proc.communicate())
    try:
        return await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
    except asyncio.TimeoutError:
        await terminate(proc)
        await task
        raise
    except asyncio.CancelledError:
        await terminate(proc)
        await task
        raise
