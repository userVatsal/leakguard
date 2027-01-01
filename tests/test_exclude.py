"""--exclude must skip matching files in the code and in the history, and nothing else."""
from leakguard.cli import excluded, main


def test_exclude_matches_paths_and_history():
    assert excluded("4f8d5c00:tests/test_scanner.py", ["tests/*"])
    assert excluded("../repo/tests/keys.py", ["tests/*"])
    assert not excluded("4f8d5c00:src/app.py", ["tests/*"])


def test_excluded_file_no_longer_fails_the_run(tmp_path, capsys):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/keys.py").write_text('password = "' + "Winter" + '2026Lion"\n')
    assert main([str(tmp_path)]) == 1
    assert main([str(tmp_path), "--exclude", "tests/*"]) == 0
