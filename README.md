# Sanitizer

A local web app that accepts Word, PDF, Markdown, and text files, strips sensitive information while preserving context through consistent placeholder mapping, and displays or exports the result as Markdown (HTML preview) with download options for text, Markdown, or JSON.

## Features

- **Consistent Placeholder Mapping** — Unlike simple redaction (which replaces all instances with `[REDACTED]`), this tool tracks unique entities and maps them to consistent placeholders:
  - "John Smith" → "Person A" (everywhere in the document)
  - "Acme Corp" → "Company A"
  - "john@example.com" → "email_A@example.com"
  - Same entity always gets the same placeholder within a document

- **Detects**: Personal names, company names, emails, phone numbers, API keys/tokens, passwords, credit card numbers, IP addresses

- **Multiple file formats**: Word (.doc, .docx), PDF, Markdown, plain text

- **Export options**: Download as .txt, .md, or .json (with mapping report)

## Run

```bash
./run.sh
```

This sets up/verifies the Python venv, runs the app on http://localhost:5555, and opens your browser.

## Requirements

- Python 3.10+

## Usage (CLI)

```python
from sanitizer.sanitize import sanitize, sanitize_with_report

# Simple sanitization
result = sanitize("John Smith works at Acme Corp.")
# Result: "Person A works at Company A."

# With mapping report (for auditing)
result, report = sanitize_with_report("John Smith works at Acme Corp.")
# result: "Person A works at Company A."
# report: {"person": {"John Smith": "Person A"}, "company": {"Acme Corp": "Company A"}}
```

## API Keys Supported

- GitHub tokens: `ghp_...`, `gho_...`, `ghu_...`
- OpenAI keys: `sk-...`
- AWS access keys: `AKIA...`
- Slack tokens: `xox[baprs]-...`
- Stripe keys: `sk_live_...`, `sk_test_...`
- Generic long tokens (32+ chars)

## License

MIT