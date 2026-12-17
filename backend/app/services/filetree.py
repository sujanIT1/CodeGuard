from pathlib import Path


def build_tree(root_dir) -> dict:
    """Build a nested dict describing the folders and files under root_dir."""
    root = Path(root_dir)

    def walk(directory: Path) -> list[dict]:
        children = []
        entries = sorted(
            directory.iterdir(),
            key=lambda p: (p.is_file(), p.name.lower()),  # folders first
        )
        for entry in entries:
            if entry.is_symlink():
                continue  # never follow symbolic links
            rel = entry.relative_to(root).as_posix()
            if entry.is_dir():
                children.append(
                    {"name": entry.name, "path": rel, "type": "dir", "children": walk(entry)}
                )
            else:
                children.append(
                    {"name": entry.name, "path": rel, "type": "file", "size": entry.stat().st_size}
                )
        return children

    return {"name": root.name, "path": "", "type": "dir", "children": walk(root)}
