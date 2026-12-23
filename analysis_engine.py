
import os
import re
import csv
import json
import hashlib
import xml.etree.ElementTree as ET

from email import policy
from email.parser import BytesParser
from datetime import datetime, timezone
from urllib.parse import urlparse


# Maximum amount of text to inspect from one file.
MAX_ANALYSIS_SIZE = 10 * 1024 * 1024


def calculate_hash(file_path):
    """Calculate SHA-256 of a file."""

    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def extract_iocs(text):
    """Extract common indicators of compromise."""

    # URLs
    urls = set(
        re.findall(r'https?://[^\s<>"\']+', text, re.IGNORECASE)
    )

    # Email addresses
    emails = set(
        re.findall(
            r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
            text
        )
    )

    # IPv4 addresses (followed by validation)
    possible_ips = set(
        re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    )

    ips = set()

    for ip in possible_ips:
        parts = ip.split(".")

        if all(0 <= int(part) <= 255 for part in parts):
            ips.add(ip)

    # Domains found in URLs
    domains = set()

    for url in urls:
        try:
            domain = urlparse(url).hostname

            if domain:
                domains.add(domain.lower())
        except ValueError:
            pass

    return {
        "urls": sorted(urls),
        "emails": sorted(emails),
        "ip_addresses": sorted(ips),
        "domains": sorted(domains)
    }


def extract_email(file_path):
    """Extract useful information from an .eml email."""

    with open(file_path, "rb") as file:
        message = BytesParser(policy=policy.default).parse(file)

    body = ""

    if message.is_multipart():
        for part in message.walk():

            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content()
                except (LookupError, UnicodeError):
                    continue
    else:
        try:
            body = message.get_content()
        except (LookupError, UnicodeError):
            body = ""

    return {
        "sender": str(message.get("From", "")),
        "receiver": str(message.get("To", "")),
        "subject": str(message.get("Subject", "")),
        "date": str(message.get("Date", "")),
        "body": str(body)
    }


def analyze_file(file_path, original_filename):
    """Analyze a supported evidence file."""

    if not os.path.isfile(file_path):
        raise FileNotFoundError("Analysis file was not found.")

    file_size = os.path.getsize(file_path)

    if file_size > MAX_ANALYSIS_SIZE:
        raise ValueError("File is too large for Phase 4 analysis.")

    extension = os.path.splitext(original_filename)[1].lower()

    # General file metadata
    file_info = os.stat(file_path)

    metadata = {
        "filename": original_filename,
        "extension": extension,
        "size_bytes": file_size,
        "created_time": datetime.fromtimestamp(
            file_info.st_ctime, timezone.utc
        ).isoformat(),
        "modified_time": datetime.fromtimestamp(
            file_info.st_mtime, timezone.utc
        ).isoformat(),
        "sha256": calculate_hash(file_path)
    }

    extracted_data = {}
    text_content = ""

    # TXT and LOG
    if extension in [".txt", ".log"]:
        with open(file_path, "r", encoding="utf-8", errors="replace") as file:
            text_content = file.read()

        extracted_data["content_preview"] = text_content[:3000]

    # CSV
    elif extension == ".csv":
        with open(
            file_path, "r", encoding="utf-8-sig", errors="replace",
            newline=""
        ) as file:

            reader = csv.DictReader(file)

            rows = list(reader)

            extracted_data["columns"] = reader.fieldnames or []
            extracted_data["row_count"] = len(rows)
            extracted_data["rows_preview"] = rows[:10]

            text_content = json.dumps(rows, ensure_ascii=False)

    # JSON
    elif extension == ".json":
        with open(file_path, "r", encoding="utf-8-sig") as file:
            data = json.load(file)

        extracted_data["data_type"] = type(data).__name__
        extracted_data["content_preview"] = data

        text_content = json.dumps(data, ensure_ascii=False)

    # XML
    elif extension == ".xml":
        tree = ET.parse(file_path)
        root = tree.getroot()

        extracted_data["root_element"] = root.tag
        extracted_data["element_count"] = sum(
            1 for element in root.iter()
        )

        text_content = ET.tostring(
            root, encoding="unicode"
        )

        extracted_data["content_preview"] = text_content[:3000]

    # Email
    elif extension == ".eml":
        email_data = extract_email(file_path)

        extracted_data["email"] = email_data

        text_content = (
            email_data["sender"] + " " +
            email_data["receiver"] + " " +
            email_data["subject"] + " " +
            email_data["body"]
        )

    else:
        extracted_data["message"] = (
            "General metadata extracted. "
            "Content analysis is not supported for this file type yet."
        )

    # Extract IOCs from readable content
    iocs = extract_iocs(text_content)

    return {
        "metadata": metadata,
        "extracted_data": extracted_data,
        "iocs": iocs,
        "analysis_time": datetime.now(timezone.utc).isoformat()
    }
