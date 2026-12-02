"""
Concurrent Unified OSINT Search Orchestrator.
Classifies the user input, executes direct and safe-pivot plugins concurrently
using execute_tool_process (strictly excluding ExifTool), streams live SSE events,
and yields the strictly verified aggregated intelligence payload.
"""

import asyncio
import socket
import time
from typing import Any, AsyncGenerator, Optional

from app.core.aggregator import aggregate_results
from app.core.classifier import (
    EXCLUDED_TOOLS,
    TOOL_DISPLAY_NAMES,
    ClassificationPlan,
    PlannedTool,
    UnifiedInputType,
    classify_input,
)
from app.core.plugin_loader import get_plugin
from app.core.runner import execute_tool_process
from app.core.validators import DOMAIN_REGEX


def _passive_ptr_lookup(ip_addr: str) -> Optional[str]:
    """Performs a passive reverse DNS PTR lookup for an IP address."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip_addr)
        clean_host = hostname.strip().lower().rstrip(".")
        if clean_host and DOMAIN_REGEX.match(clean_host):
            return clean_host
    except Exception:
        return None
    return None


async def _run_planned_tools(
    planned: list[PlannedTool],
    default_country: str,
    event_queue: asyncio.Queue,
) -> list[dict[str, Any]]:
    """
    Runs a list of PlannedTool objects concurrently and pushes live SSE events
    to event_queue. Returns the list of completed ToolResult dicts.
    """
    completed_results: list[dict[str, Any]] = []
    lock = asyncio.Lock()

    async def _worker(tool_plan: PlannedTool):
        if tool_plan.tool_id in EXCLUDED_TOOLS:
            return

        plugin = get_plugin(tool_plan.tool_id)
        if not plugin:
            await event_queue.put({
                "type": "tool_error",
                "data": {
                    "tool_id": tool_plan.tool_id,
                    "tool_name": tool_plan.tool_name,
                    "stage": tool_plan.stage,
                    "line": f"Plugin '{tool_plan.tool_id}' is not registered.",
                },
            })
            return

        await event_queue.put({
            "type": "tool_start",
            "data": {
                "tool_id": plugin.manifest.id,
                "tool_name": plugin.manifest.name,
                "target": tool_plan.target,
                "stage": tool_plan.stage,
                "reason": tool_plan.reason,
            },
        })

        if tool_plan.tool_id == "phoneinfoga" and hasattr(plugin.adapter, "build_command"):
            try:
                cmd = plugin.adapter.build_command(tool_plan.target, default_country=default_country)
            except TypeError:
                cmd = plugin.build_command(tool_plan.target)
        else:
            cmd = plugin.build_command(tool_plan.target)

        async for event in execute_tool_process(
            cmd=cmd,
            tool_id=plugin.manifest.id,
            tool_name=plugin.manifest.name,
            user_input=tool_plan.target,
            timeout_seconds=plugin.manifest.timeout_seconds,
        ):
            ev_type = event.get("type")
            if ev_type == "log":
                await event_queue.put({
                    "type": "tool_log",
                    "data": {
                        "tool_id": plugin.manifest.id,
                        "tool_name": plugin.manifest.name,
                        "stage": tool_plan.stage,
                        "line": event["data"],
                    },
                })
            elif ev_type == "error":
                await event_queue.put({
                    "type": "tool_error",
                    "data": {
                        "tool_id": plugin.manifest.id,
                        "tool_name": plugin.manifest.name,
                        "stage": tool_plan.stage,
                        "line": event["data"],
                    },
                })
            elif ev_type == "complete":
                final_res = dict(event["data"])
                raw_text = final_res.get("raw", "")
                final_res["findings"] = plugin.parse_output(raw_text)
                final_res["stage"] = tool_plan.stage
                async with lock:
                    completed_results.append(final_res)
                await event_queue.put({
                    "type": "tool_complete",
                    "data": final_res,
                })

    tasks = [asyncio.create_task(_worker(tp)) for tp in planned if tp.tool_id not in EXCLUDED_TOOLS]
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)

    return completed_results


async def run_unified_search(
    raw_input: str,
    default_country: str = "IN",
    override_type: Optional[str] = None,
    strict: bool = True,
) -> AsyncGenerator[dict[str, Any], None]:
    """
    Executes the full Unified OSINT Search workflow and yields SSE event dicts:
      - {'type': 'classified', 'data': plan_dict}
      - {'type': 'unified_error', 'data': {...}} (if unsupported/invalid input)
      - {'type': 'tool_start', 'data': {...}}
      - {'type': 'tool_log', 'data': {...}}
      - {'type': 'tool_error', 'data': {...}}
      - {'type': 'tool_complete', 'data': {...}}
      - {'type': 'unified_complete', 'data': aggregated_payload}
    """
    start_time = time.time()
    plan: ClassificationPlan = classify_input(
        raw_input=raw_input,
        default_country=default_country,
        override_type=override_type,
    )

    yield {"type": "classified", "data": plan.model_dump()}

    if not plan.is_supported:
        yield {
            "type": "unified_error",
            "data": {
                "error": plan.error or "Unsupported input.",
                "hint": plan.hint,
                "plan": plan.model_dump(),
            },
        }
        return

    event_queue: asyncio.Queue = asyncio.Queue()
    direct_results: list[dict[str, Any]] = []
    pivot_results: list[dict[str, Any]] = []
    pivot_context: Optional[str] = None

    # Launch direct tools + any already-known pivot tools (e.g. non-free email domain) concurrently
    initial_tools = [
        tp for tp in (plan.direct_tools + plan.pivot_tools)
        if tp.tool_id not in EXCLUDED_TOOLS
    ]

    if plan.detected_type == UnifiedInputType.EMAIL and plan.pivot_tools:
        pivot_target = plan.pivot_tools[0].target
        pivot_context = f"Derived from Email Domain: {pivot_target}"

    async def _run_all_stages():
        nonlocal direct_results, pivot_results, pivot_context
        try:
            # Start initial batch + passive PTR lookup (for IP targets) concurrently
            ptr_task = None
            if plan.detected_type == UnifiedInputType.IP:
                ptr_task = asyncio.wait_for(
                    asyncio.to_thread(_passive_ptr_lookup, plan.normalized_input),
                    timeout=3.0,
                )

            batch_task = asyncio.create_task(
                _run_planned_tools(initial_tools, plan.default_country, event_queue)
            )

            if ptr_task is not None:
                try:
                    ptr_domain = await ptr_task
                except Exception:
                    ptr_domain = None

                if ptr_domain:
                    pivot_context = f"Derived from Reverse DNS: {ptr_domain}"
                    ptr_plan = [
                        PlannedTool(
                            tool_id="whois",
                            tool_name=TOOL_DISPLAY_NAMES.get("whois", "Domain WHOIS"),
                            target=ptr_domain,
                            stage="pivot",
                            reason=f"Reverse DNS (PTR) safe pivot for {ptr_domain}",
                        )
                    ]
                    ptr_results = await _run_planned_tools(ptr_plan, plan.default_country, event_queue)
                    pivot_results.extend(ptr_results)

            batch_completed = await batch_task
            for r in batch_completed:
                if r.get("stage") == "pivot":
                    pivot_results.append(r)
                else:
                    direct_results.append(r)
        finally:
            await event_queue.put(None)

    runner_task = asyncio.create_task(_run_all_stages())

    while True:
        item = await event_queue.get()
        if item is None:
            break
        yield item

    await runner_task

    duration_ms = int((time.time() - start_time) * 1000)
    aggregated = aggregate_results(
        plan=plan,
        direct_results=direct_results,
        pivot_results=pivot_results,
        pivot_context=pivot_context,
        duration_ms=duration_ms,
        strict=strict,
    )

    yield {"type": "unified_complete", "data": aggregated}
