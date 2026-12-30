"""Keep the README honest: run its self-contained examples and compare the output."""

import re
import shlex
from pathlib import Path

import pytest

from pysec.cli import main

README = Path(__file__).parent.parent.joinpath("README.md").read_text(encoding="utf-8")
EXAMPLES = re.findall(r"^\$ pysec (.+)\n((?:(?!```|\$ ).*\n)+)", README, re.MULTILINE)


def test_examples_were_found() -> None:
    assert [command.split()[0] for command, _ in EXAMPLES] == ["cvss", "jwt"]


@pytest.mark.parametrize(("command", "expected"), EXAMPLES)
def test_example_output(command: str, expected: str, tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.chdir(tmp_path)
    Path("words.txt").write_text("password\nsecret\n", encoding="ascii")
    main(shlex.split(command))
    assert capsys.readouterr().out == expected
