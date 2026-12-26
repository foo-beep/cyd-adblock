from pathlib import Path

root = Path(__file__).resolve().parents[1]
data = (root / "main" / "index.html").read_bytes() + b"\0"
lines = []
for offset in range(0, len(data), 16):
    chunk = data[offset:offset + 16]
    lines.append("    " + ", ".join(str(value) for value in chunk) + ",")
content = "#ifndef CYD_INDEX_HTML_H\n#define CYD_INDEX_HTML_H\n\nstatic const unsigned char cyd_index_html[] = {\n" + "\n".join(lines) + "\n};\n\n#endif\n"
(root / "main" / "index_html.h").write_text(content)
