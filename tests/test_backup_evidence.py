"""The evidence backup: complete, read back, and honest about a damaged copy."""
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import backup_evidence as b  # noqa: E402


def test_backup_restores_byte_for_byte_and_detects_damage(tmp_path, capsys):
    run = tmp_path / "runs" / "P1"
    run.mkdir(parents=True)
    (run / "polls.jsonl").write_bytes(b'{"a": 1}\r\n')
    (run / "name with space.json").write_bytes(b"{}")
    archive, n = b.backup([tmp_path / "runs"], tmp_path / "disk2")
    assert n == 2 and b.main(["--check", str(archive)]) == 0
    assert "same disk" in capsys.readouterr().err
    with zipfile.ZipFile(archive) as z:
        z.extractall(tmp_path / "restored")
    assert (tmp_path / "restored" / "runs" / "P1" / "polls.jsonl").read_bytes() == b'{"a": 1}\r\n'
    damaged = tmp_path / "damaged.zip"
    with zipfile.ZipFile(archive) as z, zipfile.ZipFile(damaged, "w") as out:
        for i in z.namelist():
            out.writestr(i, b"changed" if i.endswith("polls.jsonl") else z.read(i))
    with pytest.raises(SystemExit, match="do not match"):
        b.check(damaged)


def test_backup_refuses_a_missing_folder_and_a_target_inside_the_source(tmp_path):
    (tmp_path / "vault").mkdir()
    for folders, to in (([tmp_path / "none"], tmp_path / "x"), ([tmp_path / "vault"], tmp_path / "vault" / "copy")):
        with pytest.raises(SystemExit, match="nothing was written"):
            b.backup(folders, to)
    assert not (tmp_path / "x").exists() and not any((tmp_path / "vault").iterdir())