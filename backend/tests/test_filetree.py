from app.services.filetree import build_tree


def test_tree_structure_and_order(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "util.py").write_text("x = 1")
    (tmp_path / "app.py").write_text("print(1)")

    tree = build_tree(tmp_path)
    names = [child["name"] for child in tree["children"]]

    assert names == ["pkg", "app.py"]  # folder first, then file
    assert tree["children"][0]["type"] == "dir"
    assert tree["children"][0]["children"][0]["path"] == "pkg/util.py"
    assert tree["children"][1]["size"] == len("print(1)")


def test_symlink_is_skipped(tmp_path):
    (tmp_path / "real.py").write_text("x")
    (tmp_path / "link.py").symlink_to(tmp_path / "real.py")

    tree = build_tree(tmp_path)
    names = [child["name"] for child in tree["children"]]

    assert names == ["real.py"]