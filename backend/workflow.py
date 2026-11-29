
from typing import TypedDict

from database import find_related, save_alert, save_analysis_result

try:
    from langgraph.graph import StateGraph, START, END
except ImportError:
    StateGraph = None


class ThreatState(TypedDict):
    alert: dict
    related: list
    report: str


def investigate(alert, user_id="default"):
    save_alert(alert, user_id=user_id)
    related = find_related(alert["id"])

    if related:
        shared_indicators = sorted({
            indicator
            for item in related
            for indicator in item["shared_indicators"]
        })
        report = (
            f"Found {len(related)} earlier alert(s) with the exact same "
            f"indicator(s): {', '.join(shared_indicators)}. "
            "This is a correlation only, not a verdict that the indicator "
            "is malicious."
        )
    else:
        report = (
            "No earlier submitted alert has the same indicator type and exact "
            "value. This does not mean the indicator is safe. External "
            "reputation findings are shown separately from this local correlation."
        )

    save_analysis_result(alert["id"], report, related)
    return {"report": report, "related": related}
