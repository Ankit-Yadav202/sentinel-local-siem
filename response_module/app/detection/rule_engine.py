"""Conservative response fallback; upstream detection remains your teammate's job."""


def fallback_analysis(alert, error):
    return {"summary": "AI unavailable or invalid; human investigation required.",
            "severity": alert["severity"], "confidence": 0.0, "source": "fallback", "error": error,
            "actions": [{"code": "NOT-01", "target": None,
                         "parameters": {"message": "AI analysis failed. Review the original alert manually."},
                         "reason": "Fail-safe human triage"}]}
