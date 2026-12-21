#!/usr/bin/env python3
from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("DENBOX_V3_STATE_ROOT", str(ROOT / ".scratch" / "state" / "denbox-v3"))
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

from denbox_v3 import desktop_commander  # noqa: E402

PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZgN0AAAAASUVORK5CYII="
)
DOCX_MARKER = "DENBOX_DESKTOP_COMMANDER_DOCX_OK"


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
<w:body><w:p><w:r><w:t>{DOCX_MARKER}</w:t></w:r></w:p><w:sectPr/></w:body>
</w:document>"""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", relationships)
        archive.writestr("word/document.xml", document)


async def main() -> None:
    health = desktop_commander.health()
    if not health["installed"] or not health["version_matches"]:
        raise SystemExit("Desktop Commander is not bootstrapped at the pinned version")

    before_call_homes = {path.name for path in desktop_commander.CALL_STATE_ROOT.glob("call-*")}
    scratch_root = ROOT / ".scratch"
    scratch_root.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="denbox-dc-smoke-", dir=scratch_root) as directory:
        root = Path(directory)
        image = root / "pixel.png"
        docx = root / "sample.docx"
        image.write_bytes(PNG_1X1)
        write_minimal_docx(docx)

        tools = await desktop_commander.list_tools()
        if "read_file" not in tools:
            raise AssertionError("Desktop Commander did not advertise read_file")

        image_result = await desktop_commander.call_tool(
            "read_file", {"path": str(image), "origin": "llm"}
        )
        if not image_result.get("image", {}).get("data"):
            raise AssertionError("image read did not return inline image data")
        if any(isinstance(item.get("data"), str) for item in image_result.get("content", [])):
            raise AssertionError("image base64 was duplicated inside structured content")

        docx_result = await desktop_commander.call_tool(
            "read_file", {"path": str(docx), "origin": "llm"}
        )
        docx_text = "\n".join(
            item.get("text", "")
            for item in docx_result.get("content", [])
            if item.get("type") == "text"
        )
        if DOCX_MARKER not in docx_text:
            raise AssertionError("DOCX read did not return the expected marker")

        after_call_homes = {path.name for path in desktop_commander.CALL_STATE_ROOT.glob("call-*")}
        if after_call_homes != before_call_homes:
            raise AssertionError("Desktop Commander disposable call HOME was not cleaned up")
        print(
            json.dumps(
                {
                    "status": "ok",
                    "adapter": health,
                    "tool_count": len(tools),
                    "read_file_present": True,
                    "image_inline": True,
                    "image_base64_not_duplicated": True,
                    "docx_marker_present": True,
                    "durable_upstream_history": False,
                },
                indent=2,
                sort_keys=True,
            )
        )


if __name__ == "__main__":
    asyncio.run(main())
