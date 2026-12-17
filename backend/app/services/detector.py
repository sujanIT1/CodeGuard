from pathlib import Path

DEPENDENCY_FILES = {
    "requirements.txt": "python",
    "pyproject.toml": "python",
    "Pipfile": "python",
    "poetry.lock": "python",
    "setup.py": "python",
    "package.json": "javascript",
}

LANGUAGE_BY_EXTENSION = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
}


def detect_project(source_dir) -> dict:
    """Look at an extracted project and describe it. Never runs any code."""
    root = Path(source_dir)
    language_counts: dict[str, int] = {}
    python_files: list[str] = []
    dependency_files: list[str] = []

    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()

        if path.name in DEPENDENCY_FILES:
            dependency_files.append(rel)

        language = LANGUAGE_BY_EXTENSION.get(path.suffix.lower())
        if language:
            language_counts[language] = language_counts.get(language, 0) + 1
        if path.suffix.lower() == ".py":
            python_files.append(rel)

    primary = max(language_counts, key=language_counts.get) if language_counts else None

    return {
        "primary_language": primary,
        "is_python_project": len(python_files) > 0,
        "language_counts": language_counts,
        "python_files": python_files,
        "dependency_files": dependency_files,
    }
