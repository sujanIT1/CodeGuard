def rule_of(finding) -> str:
    """The rule name of a finding, taken from the start of its message (for example F821)."""
    return finding.message.split(":", 1)[0].strip()


def evaluate(findings, expected) -> dict:
    """Compare findings with a ground-truth list of {file, line, rule} entries."""
    found = {(f.file, f.line_start, rule_of(f)) for f in findings}
    truth = {(e["file"], e["line"], e["rule"]) for e in expected}

    true_positives = found & truth
    false_positives = found - truth
    false_negatives = truth - found

    precision = len(true_positives) / len(found) if found else 0.0
    recall = len(true_positives) / len(truth) if truth else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    return {
        "true_positives": len(true_positives),
        "false_positives": len(false_positives),
        "false_negatives": len(false_negatives),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "extra": sorted(false_positives),
        "missing": sorted(false_negatives),
        "duplicates": len(findings) - len(found),
    }
