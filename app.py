"""Sanitizer: local web service. Upload files, view sanitized Markdown as HTML, download text/md/JSON."""

import json
from pathlib import Path

import markdown
from flask import Flask, request, render_template_string, send_file, jsonify
from werkzeug.utils import secure_filename

from sanitizer.extractors import extract_text
from sanitizer.sanitize import sanitize

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024  # 20 MB

INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sanitizer</title>
  <style>
    :root { --bg: #0f0f12; --surface: #18181c; --text: #e4e4e7; --muted: #71717a; --accent: #a78bfa; }
    * { box-sizing: border-box; }
    body { font-family: system-ui, sans-serif; background: var(--bg); color: var(--text); margin: 0; min-height: 100vh; }
    .container { max-width: 900px; margin: 0 auto; padding: 2rem; }
    h1 { font-size: 1.5rem; margin-bottom: 1.5rem; color: var(--accent); }
    .upload { background: var(--surface); border: 1px dashed var(--muted); border-radius: 8px; padding: 2rem; text-align: center; margin-bottom: 2rem; }
    .upload input[type=file] { margin: 0.5rem 0; }
    .upload button { background: var(--accent); color: var(--bg); border: none; padding: 0.6rem 1.2rem; border-radius: 6px; cursor: pointer; font-weight: 600; }
    .preview { background: var(--surface); border-radius: 8px; padding: 1.5rem; margin-top: 1rem; }
    .preview h2 { font-size: 1rem; margin-bottom: 0.75rem; color: var(--muted); }
    .preview .content { background: var(--bg); padding: 1rem; border-radius: 6px; overflow: auto; max-height: 60vh; }
    .preview .content h1,h2,h3 { margin-top: 1em; }
    .preview .content pre { overflow-x: auto; }
    .actions { margin-top: 1rem; display: flex; gap: 0.5rem; flex-wrap: wrap; }
    .actions a, .actions button { background: var(--surface); color: var(--accent); border: 1px solid var(--muted); padding: 0.5rem 0.75rem; border-radius: 6px; text-decoration: none; font-size: 0.9rem; cursor: pointer; }
    .actions a:hover, .actions button:hover { background: #27272a; }
    .error { color: #f87171; margin-top: 0.5rem; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Sanitizer</h1>
    <div class="upload">
      <form method="post" action="/" enctype="multipart/form-data">
        <label for="file">Upload Word, PDF, Markdown, or text</label><br>
        <input type="file" name="file" id="file" accept=".doc,.docx,.pdf,.md,.markdown,.txt,text/*,application/pdf,application/vnd.openxmlformats-officedocument.wordprocessingml.document">
        <br>
        <button type="submit">Sanitize</button>
      </form>
      {% if error %}<p class="error">{{ error }}</p>{% endif %}
    </div>
    {% if sanitized is not none %}
    <div class="preview">
      <h2>Preview (sanitized Markdown → HTML)</h2>
      <div class="content">{{ html_content | safe }}</div>
      <div class="actions">
        <a href="{{ url_for('download', fmt='txt') }}">Download .txt</a>
        <a href="{{ url_for('download', fmt='md') }}">Download .md</a>
        <a href="{{ url_for('download', fmt='json') }}">Download .json</a>
      </div>
    </div>
    {% endif %}
  </div>
</body>
</html>
"""


@app.route("/", methods=["GET", "POST"])
def index():
    error = None
    sanitized = None
    html_content = ""

    if request.method == "POST":
        f = request.files.get("file")
        if not f or not f.filename:
            error = "No file selected."
        else:
            try:
                raw = f.read()
                filename = secure_filename(f.filename) or "document"
                text = extract_text(Path("."), filename, raw)
                sanitized = sanitize(text)
                app._last_sanitized = sanitized
            except Exception as e:
                error = str(e)

    last = getattr(app, "_last_sanitized", None)
    if last is not None:
        sanitized = last
        html_content = markdown.markdown(last, extensions=["extra", "codehilite"])

    return render_template_string(
        INDEX_HTML,
        error=error,
        sanitized=sanitized,
        html_content=html_content,
    )


@app.route("/download/<fmt>")
def download(fmt):
    data = getattr(app, "_last_sanitized", None)
    if not data:
        return jsonify({"error": "No sanitized content available. Upload a file first."}), 400

    if fmt == "txt":
        from io import BytesIO
        buf = BytesIO(data.encode("utf-8"))
        return send_file(buf, as_attachment=True, download_name="sanitized.txt", mimetype="text/plain")
    if fmt == "md":
        from io import BytesIO
        buf = BytesIO(data.encode("utf-8"))
        return send_file(buf, as_attachment=True, download_name="sanitized.md", mimetype="text/markdown")
    if fmt == "json":
        from io import BytesIO
        buf = BytesIO(json.dumps({"sanitized_markdown": data}, indent=2).encode("utf-8"))
        return send_file(buf, as_attachment=True, download_name="sanitized.json", mimetype="application/json")
    return jsonify({"error": "Unknown format"}), 400


def main():
    app.run(host="127.0.0.1", port=5555, debug=False, threaded=True)


if __name__ == "__main__":
    main()
