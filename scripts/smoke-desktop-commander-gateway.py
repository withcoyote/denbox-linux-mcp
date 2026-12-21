#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import base64
import json
import os
import signal
import socket
import sys
import tempfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENV_PYTHON = Path(
    os.environ.get("DENBOX_V3_PYTHON", str(ROOT / ".venv" / "bin" / "python"))
)
if (
    VENV_PYTHON.is_file()
    and Path(sys.executable).absolute() != VENV_PYTHON.absolute()
):
    os.execv(
        str(VENV_PYTHON),
        [str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]],
    )
sys.path.insert(0, str(ROOT / "src"))

import httpx2  # noqa: E402
from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZgN0AAAAASUVORK5CYII="
)
MARKER = "DENBOX_V3_RICH_GATEWAY_OK"


def write_minimal_docx(path: Path) -> None:
    content_types = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"""
    relationships = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"""
    document = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:body><w:p><w:r><w:t>{MARKER}</w:t></w:r></w:p><w:sectPr/></w:body>
</w:document>"""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", relationships)
        archive.writestr("word/document.xml", document)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


async def wait_ready(
    owner_socket: Path,
    port: int,
    owner: asyncio.subprocess.Process,
    gateway: asyncio.subprocess.Process,
) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if owner.returncode is not None:
            raise RuntimeError(f"owner exited early with {owner.returncode}")
        if gateway.returncode is not None:
            raise RuntimeError(f"gateway exited early with {gateway.returncode}")
        if owner_socket.exists():
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
            except OSError:
                pass
            else:
                writer.close()
                await writer.wait_closed()
                return
        await asyncio.sleep(0.1)
    raise TimeoutError("temporary owner/gateway did not become ready")


async def terminate(process: asyncio.subprocess.Process) -> None:
    if process.returncode is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(process.wait(), timeout=5)
    except TimeoutError:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await process.wait()


async def main() -> None:
    if not VENV_PYTHON.is_file() and sys.prefix == sys.base_prefix:
        raise SystemExit(f"Denbox v3 virtualenv is missing. Run: {ROOT}/scripts/bootstrap.sh")

    port = free_port()
    scratch_root = ROOT / ".scratch"
    scratch_root.mkdir(exist_ok=True)
    # Unix-domain socket paths are limited to roughly 108 bytes on Linux. Keep
    # the temporary runtime under /tmp so acceptance is independent of worktree
    # name length, while rich-file fixtures remain below /home/owner.
    with (
        tempfile.TemporaryDirectory(prefix="denbox-dc-runtime-", dir="/tmp") as runtime_directory,
        tempfile.TemporaryDirectory(prefix="denbox-dc-gateway-", dir=scratch_root) as directory,
    ):
        runtime_root = Path(runtime_directory)
        owner_socket = runtime_root / "owner.sock"
        state_root = runtime_root / "state"
        fixture = Path(directory)
        image_path = fixture / "pixel.png"
        docx_path = fixture / "sample.docx"
        owner_log = fixture / "owner.log"
        gateway_log = fixture / "gateway.log"
        image_path.write_bytes(PNG_1X1)
        write_minimal_docx(docx_path)
        env = {
            **os.environ,
            "PYTHONPATH": str(ROOT / "src"),
            "DENBOX_V3_OWNER_SOCKET": str(owner_socket),
            "DENBOX_V3_STATE_ROOT": str(state_root),
        }

        with owner_log.open("wb") as owner_output, gateway_log.open("wb") as gateway_output:
            owner = await asyncio.create_subprocess_exec(
                str(VENV_PYTHON),
                "-m",
                "denbox_v3.owner",
                env=env,
                stdout=owner_output,
                stderr=owner_output,
                start_new_session=True,
            )
            gateway = await asyncio.create_subprocess_exec(
                str(VENV_PYTHON),
                "-m",
                "denbox_v3.gateway",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--owner-socket",
                str(owner_socket),
                env=env,
                stdout=gateway_output,
                stderr=gateway_output,
                start_new_session=True,
            )
            try:
                await wait_ready(owner_socket, port, owner, gateway)
                async with httpx2.AsyncClient(trust_env=False, timeout=60) as client:
                    async with streamable_http_client(
                        f"http://127.0.0.1:{port}/mcp",
                        http_client=client,
                        terminate_on_close=False,
                    ) as (read, write):
                        async with ClientSession(read, write) as session:
                            await session.initialize()
                            tools = await session.list_tools()
                            names = [tool.name for tool in tools.tools]
                            required_tools = {
                                "computer_overview",
                                "writer_lease",
                                "preview_open",
                                "preview_card_open",
                                "artifact_present",
                                "shell_exec",
                                "operation_status",
                                "job_status",
                                "design_edit",
                                "maintenance_inspect",
                                "maintenance_apply",
                                "agent_catalog",
                                "agent_prepare",
                                "agent_inspect",
                                "agent_cancel",
                            }
                            if len(names) != 27 or not required_tools.issubset(names):
                                raise AssertionError(f"unexpected tool catalog: {names}")
                            files_tool = next(
                                tool for tool in tools.tools if tool.name == "files_inspect"
                            )
                            if (
                                "rich_read"
                                not in files_tool.input_schema["properties"]["operation"]["enum"]
                            ):
                                raise AssertionError("files_inspect does not advertise rich_read")

                            docx = await session.call_tool(
                                "files_inspect",
                                {"operation": "rich_read", "path": str(docx_path)},
                            )
                            doc_text = "\n".join(
                                getattr(item, "text", "") for item in docx.content
                            )
                            if MARKER not in doc_text:
                                raise AssertionError(
                                    "DOCX marker was not returned through the public gateway"
                                )

                            image = await session.call_tool(
                                "files_inspect",
                                {"operation": "rich_read", "path": str(image_path)},
                            )
                            if "image" not in [
                                getattr(item, "type", None) for item in image.content
                            ]:
                                raise AssertionError("PNG was not returned as MCP ImageContent")
                            structured = image.structured_content
                            if structured["adapter"] != "desktop-commander-local":
                                raise AssertionError("unexpected adapter identity")
                            if structured["image_count"] != 1:
                                raise AssertionError("unexpected image count")
                            if structured["image"]["inline_content"] is not True:
                                raise AssertionError(
                                    "structured image metadata does not mark inline content"
                                )
                            if "data" in structured["image"]:
                                raise AssertionError(
                                    "image base64 leaked into structured image metadata"
                                )
                            if any(
                                isinstance(item, dict) and "data" in item
                                for item in structured["content"]
                            ):
                                raise AssertionError(
                                    "image base64 leaked into normalized content"
                                )

                            print(
                                json.dumps(
                                    {
                                        "status": "ok",
                                        "tool_count": len(names),
                                        "operation": "rich_read",
                                        "docx_marker": True,
                                        "inline_image": True,
                                        "catalog_verified": True,
                                        "image_base64_not_duplicated": True,
                                    },
                                    indent=2,
                                    sort_keys=True,
                                )
                            )
            except Exception:
                print("--- owner log ---", file=sys.stderr)
                print(owner_log.read_text(errors="replace")[-8000:], file=sys.stderr)
                print("--- gateway log ---", file=sys.stderr)
                print(gateway_log.read_text(errors="replace")[-8000:], file=sys.stderr)
                raise
            finally:
                await terminate(gateway)
                await terminate(owner)
                owner_socket.unlink(missing_ok=True)


if __name__ == "__main__":
    asyncio.run(main())
