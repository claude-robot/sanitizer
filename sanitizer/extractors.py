"""Extract plain text from Word, PDF, Markdown, and plain text files."""

import re
from pathlib import Path


def extract_text(path: Path, filename: str, raw_bytes: bytes) -> str:
    """Extract plain text from file. Uses filename extension to choose extractor."""
    ext = (Path(filename).suffix or "").lower()
    if ext == ".txt":
        return _from_text(raw_bytes)
    if ext == ".md" or ext == ".markdown":
        return _from_text(raw_bytes)
    if ext in (".doc", ".docx"):
        return _from_docx(raw_bytes)
    if ext == ".pdf":
        return _from_pdf(raw_bytes)
    # default: try as text
    return _from_text(raw_bytes)


def _from_text(raw: bytes) -> str:
    for enc in ("utf-8", "utf-8-sig", "latin-1", "cp1252"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _from_docx(raw: bytes) -> str:
    from docx import Document
    from io import BytesIO
    doc = Document(BytesIO(raw))
    return "\n".join(p.text for p in doc.paragraphs)


def _from_pdf(raw: bytes) -> str:
    from pypdf import PdfReader
    from io import BytesIO
    reader = PdfReader(BytesIO(raw))
    return "\n".join(page.extract_text() or "" for page in reader.pages)
