"""
Upload validation (fixes F10: file type was checked by extension only).

Two layers:
  1. Name: the extension must be .txt, .json or .csv (the original check, kept).
  2. Content: the bytes must actually be a text log -
       * no NUL bytes (binary files such as images, executables and archives contain them),
       * valid UTF-8,
       * a .json file must parse as JSON, a .csv file must have a header row.
The upload size limit itself is enforced earlier by Flask (MAX_CONTENT_LENGTH -> HTTP 413).
"""
import csv
import io
import json

ALLOWED_EXTENSIONS = {"txt", "json", "csv"}


def extension_of(filename: str) -> str:
    return filename.rsplit(".", 1)[1].lower() if "." in filename else ""


def allowed_file(filename: str) -> bool:
    return extension_of(filename) in ALLOWED_EXTENSIONS


def validate_file(file) -> tuple[bool, str]:
    """Check the presence and name of a Flask FileStorage object."""
    if file is None:
        return False, "No file part in the request"
    if not file.filename:
        return False, "No file selected for uploading"
    if not allowed_file(file.filename):
        return False, "Allowed file types are txt, json, csv"
    return True, ""


def validate_content(data: bytes, filename: str) -> tuple[bool, str, str]:
    """Check the bytes are a real text log. Returns (ok, error_message, decoded_text)."""
    if not data.strip():
        return False, "The file is empty", ""
    if b"\x00" in data:
        return False, "The file contains binary data; only text log files are accepted", ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False, "The file is not valid UTF-8 text", ""

    ext = extension_of(filename)
    if ext == "json":
        try:
            json.loads(text)
        except json.JSONDecodeError:
            return False, "The .json file is not valid JSON", ""
    elif ext == "csv":
        try:
            header = next(csv.reader(io.StringIO(text)), [])
        except csv.Error:
            header = []
        if len(header) < 2:
            return False, "The .csv file has no header row", ""
    return True, "", text
