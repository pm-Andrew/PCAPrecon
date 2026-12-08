"""Formatting helpers for the command-line-style text report."""

from pathlib import Path


def section(title):
    """Create a fixed-width section divider for text report output."""
    return f'\n{"=" * 60}\n{title}\n{"=" * 60}'


def format_value(value):
    """Convert nested report lists and dictionaries into readable text."""
    if isinstance(value, list):
        return "\n".join(format_value(item) for item in value)
    if isinstance(value, dict):
        return "\n".join(f"{key}: {format_value(item)}" for key, item in value.items())
    return str(value)


def build_text_report(report):
    """Render an analysis report in the same OSI-layer order for text download."""
    lines = [f"Scanned file: {report['scanned_file']}"]
    layer_titles = (
        "L1 Physical",
        "L2 Data Link",
        "L3 Network",
        "L4 Transport",
        "L5 Session",
        "L6 Presentation",
        "L7 Application",
    )
    for title in layer_titles:
        lines.append(section(title))
        lines.append(format_value(report[title]))
    lines.append(section("Security"))
    lines.append(format_value(report.get("Security", ["N/A"])))
    return "\n".join(lines) + "\n"
