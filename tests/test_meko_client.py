import uuid
import pytest

from mekosentinel.meko_client import MekoClient


@pytest.mark.asyncio
async def test_meko_health_and_mcp_tools():
    async with MekoClient() as client:
        health = await client.health()
        assert health.get("data", {}).get("status") == "ok" or health.get("status") == "ok"
        tools = await client.mcp_list_tools()
        names = {t["name"] for t in tools}
        for required in [
            "context_search",
            "memory_add",
            "memory_promote",
            "artifact_put",
            "artifact_get",
            "datapack_create",
            "datapack_metrics",
        ]:
            assert required in names, f"Missing expected Meko MCP tool: {required}"


@pytest.mark.asyncio
async def test_datapack_memory_artifact_roundtrip():
    dp_name = f"pytest-roundtrip-{uuid.uuid4().hex[:8]}"
    async with MekoClient() as client:
        dp = await client.create_datapack(name=dp_name, description="Pytest roundtrip")
        dp_id = dp["datapack_id"]
        try:
            conv = await client.create_conversation(
                datapack_id=dp_id,
                agent_id="mekosentinel:pytest",
                title="Roundtrip check",
            )
            cid = conv["conversation_id"]
            mem = await client.memory_add(
                datapack_id=dp_id,
                conversation_id=cid,
                agent_id="mekosentinel:pytest",
                text="CONFIRMED ATTACKER TTP: AS99999 JA4_test_fp credential stuffing",
            )
            mem_id = mem["results"][0]["id"]
            assert mem_id

            await client.memory_promote(
                datapack_id=dp_id,
                conversation_id=cid,
                agent_id="mekosentinel:pytest",
                memory_ids=[mem_id],
            )

            expected_sha, art = await client.artifact_put_json(
                datapack_id=dp_id,
                conversation_id=cid,
                agent_id="mekosentinel:pytest",
                filename="proof.json",
                payload={"ok": True, "ioc": "AS99999"},
            )
            returned_hash = art.get("content_hash") or expected_sha
            raw = await client.artifact_get_bytes(
                datapack_id=dp_id,
                conversation_id=cid,
                agent_id="mekosentinel:pytest",
                content_hash=returned_hash,
            )
            assert b"AS99999" in raw
        finally:
            await client.delete_datapack(dp_id)
