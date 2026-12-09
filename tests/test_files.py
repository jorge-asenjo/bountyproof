"""scope.json and the hunter profile are written atomically: a cut never leaves half a file."""

import json
import os

import pytest

from bountyproof import files, profile, scope


def test_write_atomic_replaces_and_leaves_no_temp(tmp_path):
    target = tmp_path / "notes" / "scope.json"
    files.write_atomic(target, '{"a": 1}\n')
    files.write_atomic(target, '{"a": 2}\n')
    assert target.read_bytes() == b'{"a": 2}\n'
    assert [p.name for p in target.parent.iterdir()] == ["scope.json"]


def test_a_cut_before_the_rename_keeps_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "scope.json"
    target.write_text('{"inScope": ["app.example.com"]}\n', encoding="utf-8")

    def cut(src, dst):
        raise KeyboardInterrupt  # the process dies between writing the temp file and the rename

    monkeypatch.setattr(os, "replace", cut)
    with pytest.raises(KeyboardInterrupt):
        files.write_atomic(target, '{"inScope": [')
    assert json.loads(target.read_text(encoding="utf-8")) == {"inScope": ["app.example.com"]}
    assert [p.name for p in tmp_path.iterdir()] == ["scope.json"]


def test_scope_and_profile_go_through_it(make_ws, monkeypatch):
    seen = []
    real = files.write_atomic
    monkeypatch.setattr(files, "write_atomic", lambda path, text: (seen.append(path.name), real(path, text)))
    ws = make_ws()
    scope.save(ws / "notes" / "scope.json", {"inScope": ["app.example.com"]})
    profile.save(profile.Profile(created="2026-12-08"))
    assert seen == ["scope.json", "profile.json"]
    assert scope.load(ws / "notes" / "scope.json") == {"inScope": ["app.example.com"]}
