# Sanitizer

A local web app that accepts Word, PDF, Markdown, and text files, strips sensitive information (names, company names, API keys, passwords, etc.), and displays or exports the result as Markdown (HTML preview) with download options for text, Markdown, or JSON.

## Run

```bash
./run.sh
```

This sets up/verifies the Python venv, runs the app on http://localhost:5555, and opens your browser.

## Requirements

- Python 3.10+
