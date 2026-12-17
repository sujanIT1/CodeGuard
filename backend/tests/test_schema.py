from app.schemas.finding import Category, Confidence, Finding, Severity


def test_finding_can_be_created():
    f = Finding(
        id="f1",
        title="Test",
        category=Category.security,
        severity=Severity.high,
        confidence=Confidence.likely,
        file="a.py",
        line_start=1,
        line_end=1,
        snippet="x = 1",
        detection_method="ast_rule",
        message="demo",
    )
    assert f.evidence == []
    assert f.severity.value == "high"
