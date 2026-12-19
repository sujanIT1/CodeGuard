import pytest

from engine.run_eval import PROJECTS, evaluate_project, summarise

# Known results (true positives, false positives, false negatives) per project.
# If a detector change moves these numbers, look at why before updating them.
KNOWN = {
    "project_errors": (10, 0, 0),
    "project_vuln": (11, 0, 0),
    "project_web": (8, 2, 0),
    "project_cli": (6, 0, 0),
    "project_secrets": (4, 0, 1),
    "project_clean": (0, 0, 0),
}


def test_every_project_is_listed():
    assert set(KNOWN) == set(PROJECTS)


@pytest.mark.parametrize("name", list(KNOWN))
def test_project_results_match_known_numbers(name):
    ev = evaluate_project(name)
    assert ev["warnings"] == []
    assert (ev["true_positives"], ev["false_positives"], ev["false_negatives"]) == KNOWN[name]


def test_clean_project_has_no_findings_at_all():
    assert evaluate_project("project_clean")["false_positives"] == 0


def test_overall_recall_is_high():
    t = summarise([evaluate_project(n) for n in KNOWN])
    assert t["recall"] >= 0.95 and t["precision"] >= 0.9
