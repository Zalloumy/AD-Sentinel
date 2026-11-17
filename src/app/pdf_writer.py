"""A very small PDF writer (standard library only).

Produces simple, text-based, multi-page Letter-size documents using the built-in
Helvetica fonts. It exists so reports can be downloaded as real PDF files without
adding a third-party dependency.
"""
from __future__ import annotations

PAGE_W, PAGE_H = 612.0, 792.0
MARGIN = 54.0
# Helvetica advance widths for characters 32..126 (1/1000 em).
_WIDTHS = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556,
           556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833,
           722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556,
           556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334,
           260, 334, 584]
_REPLACEMENTS = {"—": "-", "–": "-", "‘": "'", "’": "'", "“": '"', "”": '"', "•": "-",
                 "→": "->", "×": "x", "…": "...", " ": " ", "\t": " "}
COLORS = {"ink": (0.09, 0.15, 0.18), "muted": (0.38, 0.44, 0.47), "accent": (0.04, 0.37, 0.39), "critical": (0.66, 0.11, 0.09),
          "warning": (0.62, 0.36, 0.02), "good": (0.10, 0.42, 0.27), "rule": (0.80, 0.84, 0.86)}


def _latin(text: str) -> str:
    for src, dst in _REPLACEMENTS.items():
        text = text.replace(src, dst)
    return text.encode("latin-1", "replace").decode("latin-1")


def text_width(text: str, size: float, bold: bool = False) -> float:
    total = sum(_WIDTHS[ord(ch) - 32] if 32 <= ord(ch) <= 126 else 556 for ch in text)
    return total * size / 1000.0 * (1.07 if bold else 1.0)


def _escape(text: str) -> bytes:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("latin-1", "replace")


class SimplePdf:
    def __init__(self, title: str, footer: str = "") -> None:
        self.title = _latin(title)
        self.footer = _latin(footer)
        self.pages: list[list[bytes]] = []
        self.y = 0.0
        self._new_page()

    # ---------------------------------------------------------------- layout primitives
    def _new_page(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def _ensure(self, height: float) -> None:
        if self.y - height < MARGIN + 24:
            self._new_page()

    def _draw(self, text: str, x: float, y: float, size: float, bold: bool, color: str) -> None:
        r, g, b = COLORS[color]
        font = b"/F2" if bold else b"/F1"
        self.pages[-1].append(b"BT %s %.1f Tf %.3f %.3f %.3f rg %.1f %.1f Td (%s) Tj ET" % (
            font, size, r, g, b, x, y, _escape(text)))

    def wrap(self, text: str, size: float, width: float, bold: bool = False) -> list[str]:
        lines: list[str] = []
        for paragraph in _latin(text).split("\n"):
            current = ""
            for word in paragraph.split():
                while text_width(word, size, bold) > width and len(word) > 1:  # hard-break very long tokens
                    cut = max(1, int(len(word) * width / text_width(word, size, bold)) - 1)
                    if current:
                        lines.append(current)
                        current = ""
                    lines.append(word[:cut])
                    word = word[cut:]
                trial = f"{current} {word}".strip()
                if text_width(trial, size, bold) <= width:
                    current = trial
                else:
                    lines.append(current)
                    current = word
            lines.append(current)
        return lines or [""]

    def text(self, text: str, size: float = 10, bold: bool = False, color: str = "ink", indent: float = 0,
             gap: float = 4, width: float | None = None) -> None:
        width = width or (PAGE_W - 2 * MARGIN - indent)
        leading = size * 1.38
        for line in self.wrap(text, size, width, bold):
            self._ensure(leading)
            self.y -= leading
            self._draw(line, MARGIN + indent, self.y, size, bold, color)
        self.y -= gap

    def heading(self, text: str, level: int = 1) -> None:
        size = {0: 18, 1: 13, 2: 11}[level]
        self._ensure(size * 3)
        self.y -= 6 if level else 0
        self.text(text, size=size, bold=True, color="accent" if level == 1 else "ink", gap=3 if level else 2)
        if level == 1:
            self.rule()

    def rule(self) -> None:
        r, g, b = COLORS["rule"]
        self.pages[-1].append(b"%.3f %.3f %.3f RG 0.6 w %.1f %.1f m %.1f %.1f l S" % (r, g, b, MARGIN, self.y, PAGE_W - MARGIN, self.y))
        self.y -= 5

    def pair(self, label: str, value: str, label_width: float = 150, color: str = "ink") -> None:
        size, leading = 9.5, 13.2
        lines = self.wrap(value, size, PAGE_W - 2 * MARGIN - label_width)
        label_lines = self.wrap(label, size, label_width - 8, bold=True)
        rows = max(len(lines), len(label_lines))
        self._ensure(leading * min(rows, 3))
        for index in range(rows):
            self._ensure(leading)
            self.y -= leading
            if index < len(label_lines):
                self._draw(label_lines[index], MARGIN, self.y, size, True, "muted")
            if index < len(lines):
                self._draw(lines[index], MARGIN + label_width, self.y, size, False, color)
        self.y -= 3

    def bullet(self, text: str, color: str = "ink", marker: str = "-") -> None:
        size, leading = 9.5, 13.2
        lines = self.wrap(text, size, PAGE_W - 2 * MARGIN - 14)
        for index, line in enumerate(lines):
            self._ensure(leading)
            self.y -= leading
            if index == 0:
                self._draw(marker, MARGIN + 2, self.y, size, True, color)
            self._draw(line, MARGIN + 14, self.y, size, False, "ink")
        self.y -= 2

    def space(self, points: float = 6) -> None:
        self.y -= points

    # ---------------------------------------------------------------- serialization
    def render(self) -> bytes:
        objects: list[bytes] = []

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        font_regular = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        font_bold = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        pages_id = len(objects) + 1
        add(b"")  # placeholder for the page tree
        page_ids = []
        total = len(self.pages)
        for number, operations in enumerate(self.pages, start=1):
            r, g, b = COLORS["muted"]
            footer = f"{self.footer}    Page {number} of {total}" if self.footer else f"Page {number} of {total}"
            stream = b"\n".join(operations + [b"BT /F1 8 Tf %.3f %.3f %.3f rg %.1f %.1f Td (%s) Tj ET" % (
                r, g, b, MARGIN, MARGIN - 18, _escape(footer))])
            content_id = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            page_ids.append(add(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> >>"
                % (pages_id, PAGE_W, PAGE_H, content_id, font_regular, font_bold)))
        objects[pages_id - 1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (
            b" ".join(b"%d 0 R" % pid for pid in page_ids), len(page_ids))
        catalog_id = add(b"<< /Type /Catalog /Pages %d 0 R >>" % pages_id)
        info_id = add(b"<< /Title (%s) /Producer (AD-Sentinel) >>" % _escape(self.title))

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for index, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out += b"%d 0 obj\n" % index + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        for offset in offsets:
            out += b"%010d 00000 n \n" % offset
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
            len(objects) + 1, catalog_id, info_id, xref)
        return bytes(out)
