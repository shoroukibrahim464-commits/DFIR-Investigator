
import os
import re

from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser


# Find timestamps such as:
# 2026-11-19 14:30:00
# 2026-11-19T14:30:00
# 2026-11-19T14:30:00+02:00
# 2026-11-19T14:30:00Z

TIMESTAMP_PATTERN = re.compile(
    r'\b\d{4}-\d{2}-\d{2}[T ]'
    r'\d{2}:\d{2}:\d{2}'
    r'(?:\.\d+)?'
    r'(?:Z|[+-]\d{2}:?\d{2})?\b'
)


def normalize_timestamp(value):
    """
    Convert a timestamp into UTC ISO format.

    If the timestamp has no timezone, UTC is assumed.
    The function also returns a note explaining that assumption.
    """

    value = value.strip()

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    # Convert timezone format such as +0200 to +02:00
    if re.search(r'[+-]\d{4}$', value):
        value = value[:-2] + ":" + value[-2:]

    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

        return (
            timestamp.isoformat(),
            "Timezone was not specified; UTC assumed for sorting."
        )

    timestamp = timestamp.astimezone(timezone.utc)

    return timestamp.isoformat(), "Timezone converted to UTC."


def extract_log_events(file_path, evidence_id, case_id):
    """Extract ISO timestamps from TXT and LOG files."""

    events = []

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line_number, line in enumerate(file, start=1):

            match = TIMESTAMP_PATTERN.search(line)

            if not match:
                continue

            original_timestamp = match.group()

            try:
                event_time, timezone_note = normalize_timestamp(
                    original_timestamp
                )

                events.append({
                    "case_id": case_id,
                    "evidence_id": evidence_id,
                    "event_time": event_time,
                    "original_timestamp": original_timestamp,
                    "source_type": "Log Timestamp",
                    "description": (
                        f"Timestamp found on line {line_number}: "
                        f"{line.strip()[:300]}"
                    ),
                    "timezone_note": timezone_note
                })

            except ValueError:
                # Ignore invalid timestamp values
                continue

    return events


def extract_email_event(file_path, evidence_id, case_id):
    """Extract the Date header from an EML email."""

    with open(file_path, "rb") as file:
        message = BytesParser(policy=policy.default).parse(file)

    date_header = message.get("Date")

    if not date_header:
        return []

    try:
        email_date = message["Date"].datetime

        if email_date is None:
            return []

        original_timestamp = str(date_header)

        if email_date.tzinfo is None:
            email_date = email_date.replace(tzinfo=timezone.utc)
            timezone_note = (
                "Email date had no timezone; UTC assumed for sorting."
            )
        else:
            email_date = email_date.astimezone(timezone.utc)
            timezone_note = "Email date converted to UTC."

        return [{
            "case_id": case_id,
            "evidence_id": evidence_id,
            "event_time": email_date.isoformat(),
            "original_timestamp": original_timestamp,
            "source_type": "Email Date",
            "description": (
                "Email received date header. "
                f"Subject: {message.get('Subject', 'No subject')}"
            ),
            "timezone_note": timezone_note
        }]

    except (ValueError, TypeError, AttributeError):
        return []


def extract_timeline_events(
    file_path,
    original_filename,
    evidence_id,
    case_id
):
    """Choose the appropriate timestamp extractor."""

    if not os.path.isfile(file_path):
        raise FileNotFoundError("Evidence file was not found.")

    extension = os.path.splitext(original_filename)[1].lower()

    if extension in [".txt", ".log"]:
        return extract_log_events(
            file_path,
            evidence_id,
            case_id
        )

    elif extension == ".eml":
        return extract_email_event(
            file_path,
            evidence_id,
            case_id
        )

    return []
