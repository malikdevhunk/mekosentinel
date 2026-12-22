from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

import httpx

from mekosentinel.config import MekoConfig, load_config


class MekoError(RuntimeError):
    """Raised when Meko MCP or REST returns an error."""


class MekoClient:
    """Async client for Meko Context Engine over official MCP (/mcp) and REST (/api/v1)."""

    def __init__(self, config: MekoConfig | None = None) -> None:
        self.config = config or load_config()
        self._req_id = 0
        self._control_conv_id: str | None = None
        self._client = httpx.AsyncClient(
            timeout=self.config.timeout_s,
            headers={
                "Authorization": f"Bearer {self.config.token}",
                "Accept": "application/json, text/event-stream",
            },
        )

    async def __aenter__(self) -> "MekoClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    async def health(self) -> dict[str, Any]:
        resp = await self._client.get(f"{self.config.base_url.rstrip('/')}/healthz")
        resp.raise_for_status()
        try:
            return resp.json()
        except Exception:
            return {"status": resp.text.strip() or "ok", "http_status": resp.status_code}

    async def rest_get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.config.rest_url}/{path.lstrip('/')}"
        resp = await self._client.get(url, params=params)
        resp.raise_for_status()
        return resp.json()

    async def mcp_list_tools(self) -> list[dict[str, Any]]:
        payload = {"jsonrpc": "2.0", "id": self._next_id(), "method": "tools/list", "params": {}}
        data = await self._mcp_post(payload)
        return data.get("result", {}).get("tools", [])

    def _unwrap_mcp_result(self, tool_name: str, result: dict[str, Any]) -> Any:
        if result.get("isError"):
            raise MekoError(f"MCP tool {tool_name} failed: {result}")
        parsed: Any = None
        sc = result.get("structuredContent")
        if sc is not None:
            if isinstance(sc, dict) and isinstance(sc.get("result"), str):
                try:
                    parsed = json.loads(sc["result"])
                except json.JSONDecodeError:
                    parsed = {"text": sc["result"]}
            else:
                parsed = sc
        else:
            content = result.get("content", [])
            if isinstance(content, list) and content:
                text_parts = [
                    c.get("text", "")
                    for c in content
                    if isinstance(c, dict) and c.get("type") == "text"
                ]
                joined = "\n".join(p for p in text_parts if p)
                if joined:
                    try:
                        parsed = json.loads(joined)
                    except json.JSONDecodeError:
                        parsed = {"text": joined}
        if parsed is None:
            parsed = result
        if isinstance(parsed, dict) and parsed.get("error") and not parsed.get("id") and not parsed.get("datapack_id"):
            raise MekoError(f"Meko tool {tool_name} error: {parsed}")
        return parsed

    async def mcp_call(self, tool_name: str, arguments: dict[str, Any]) -> Any:
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_id(),
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        data = await self._mcp_post(payload)
        if "error" in data:
            raise MekoError(f"MCP error calling {tool_name}: {data['error']}")
        return self._unwrap_mcp_result(tool_name, data.get("result", {}))

    async def _mcp_post(self, payload: dict[str, Any]) -> dict[str, Any]:
        resp = await self._client.post(
            self.config.mcp_url,
            json=payload,
            headers={"Content-Type": "application/json"},
        )
        resp.raise_for_status()
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            last_obj: dict[str, Any] | None = None
            for line in resp.text.splitlines():
                if line.startswith("data:"):
                    raw = line[5:].strip()
                    if raw:
                        last_obj = json.loads(raw)
            if last_obj is None:
                raise MekoError("Empty SSE response from Meko MCP")
            return last_obj
        return resp.json()

    async def _ensure_control_conversation(self) -> str:
        if self._control_conv_id:
            return self._control_conv_id
        conv = await self.mcp_call(
            "conversation_create",
            {"agent_id": "mekosentinel:control", "title": "MekoSentinel Control Session"},
        )
        cid = conv.get("id") or conv.get("conversation_id")
        if not cid:
            raise MekoError(f"Could not create control conversation: {conv}")
        self._control_conv_id = str(cid)
        return self._control_conv_id

    # ---- High-level Meko MCP operations ----

    async def create_datapack(self, name: str, description: str | None = None) -> dict[str, Any]:
        cid = await self._ensure_control_conversation()
        dp = await self.mcp_call("datapack_create", {"name": name, "conversation_id": cid})
        dp_id = dp.get("datapack_id") or dp.get("id")
        if dp_id and "datapack_id" not in dp:
            dp["datapack_id"] = dp_id
        if description and dp_id:
            await self.mcp_call(
                "datapack_update",
                {"datapack_id": dp_id, "name": name, "description": description, "conversation_id": cid},
            )
        return dp

    async def delete_datapack(self, datapack_id: str) -> Any:
        cid = await self._ensure_control_conversation()
        return await self.mcp_call("datapack_delete", {"datapack_id": datapack_id, "conversation_id": cid})

    async def list_datapacks(self) -> list[dict[str, Any]]:
        res = await self.rest_get("datapacks")
        if isinstance(res, dict):
            return res.get("data", [])
        return res

    async def create_conversation(
        self,
        *,
        datapack_id: str,
        agent_id: str,
        title: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "datapack_id": datapack_id,
            "agent_id": agent_id,
            "title": title,
        }
        if metadata:
            args["metadata"] = metadata
        conv = await self.mcp_call("conversation_create", args)
        cid = conv.get("conversation_id") or conv.get("id")
        if cid and "conversation_id" not in conv:
            conv["conversation_id"] = cid
        return conv

    async def add_conversation_message(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        user_input: str,
        agent_output: str,
        reasoning: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "datapack_id": datapack_id,
            "conversation_id": conversation_id,
            "agent_id": agent_id,
            "input": user_input,
            "output": agent_output,
        }
        if reasoning:
            args["reasoning"] = reasoning
        if metadata:
            args["metadata"] = metadata
        return await self.mcp_call("conversation_add_message", args)

    async def context_search(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        query: str,
        limit: int = 5,
        force_source: str = "auto",
    ) -> dict[str, Any]:
        return await self.mcp_call(
            "context_search",
            {
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "query": query,
                "limit": limit,
                "force_source": force_source,
            },
        )

    async def memory_add(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        text: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        args: dict[str, Any] = {
            "datapack_id": datapack_id,
            "conversation_id": conversation_id,
            "agent_id": agent_id,
            "text": text,
        }
        if metadata:
            args["metadata"] = metadata
        return await self.mcp_call("memory_add", args)

    async def memory_promote(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        memory_ids: list[str],
    ) -> dict[str, Any]:
        return await self.mcp_call(
            "memory_promote",
            {
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "memory_ids": memory_ids,
            },
        )

    async def upload_knowledge_file(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        path: str,
    ) -> dict[str, Any]:
        return await self.mcp_call(
            "knowledgebase_upload_file",
            {
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "path": path,
            },
        )

    async def artifact_put_json(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        filename: str,
        payload: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        raw = json.dumps(payload, indent=2, sort_keys=True).encode("utf-8")
        expected_sha = hashlib.sha256(raw).hexdigest()
        b64 = base64.b64encode(raw).decode("ascii")
        res = await self.mcp_call(
            "artifact_put",
            {
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "filename": filename,
                "content_type": "application/json",
                "content_base64": b64,
            },
        )
        return expected_sha, res

    async def artifact_get_bytes(
        self,
        *,
        datapack_id: str,
        conversation_id: str,
        agent_id: str,
        content_hash: str,
    ) -> bytes:
        res = await self.mcp_call(
            "artifact_get",
            {
                "datapack_id": datapack_id,
                "conversation_id": conversation_id,
                "agent_id": agent_id,
                "content_hash": content_hash,
            },
        )
        b64 = res.get("content_base64", "")
        return base64.b64decode(b64)

    async def datapack_metrics(
        self,
        *,
        datapack_id: str,
        conversation_id: str | None = None,
        days: int = 30,
    ) -> dict[str, Any]:
        cid = conversation_id or await self._ensure_control_conversation()
        return await self.mcp_call(
            "datapack_metrics",
            {"datapack_id": datapack_id, "conversation_id": cid, "days": days},
        )
