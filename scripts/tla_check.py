"""Model-check the TLA+ specs in specs/tla/ with TLC and compare each model's verdict to its expectation.

A spec's main model (``<Spec>.cfg``) must find no error. Every variant model
(``<Spec>_<variant>.cfg``) removes one guard or assumption and must be refuted by the
invariant its header names: that proves the guard is the thing that holds the property,
not a vacuous model. The expectation is the ``Expected:`` line of each .cfg header.

Needs Java 11+ and tla2tools.jar: ``--jar`` or ``TLA2TOOLS_JAR``; ``--java`` or ``JAVA``.
Run: ``python scripts/tla_check.py`` (``just check-tla``).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

SPECS = Path(__file__).resolve().parent.parent / "specs" / "tla"
_EXPECTED = re.compile(r"Expected: (?:no error|(\w+) is violated)")
_VIOLATED = re.compile(r"^Error: Invariant (\w+) is violated", re.MULTILINE)
_CLEAN = "Model checking completed. No error has been found."
_TIMEOUT_SECONDS = 600  # each model checks in seconds; a hang is a bug in the spec


@dataclass(frozen=True)
class Model:
    spec: Path
    cfg: Path
    expected: str | None  # the invariant TLC must refute, or None for a clean run


def models() -> list[Model]:
    found = []
    for spec in sorted(SPECS.glob("*.tla")):
        for cfg in sorted(SPECS.glob(f"{spec.stem}*.cfg")):
            if cfg.stem != spec.stem and not cfg.stem.startswith(f"{spec.stem}_"):
                continue
            match = _EXPECTED.search(cfg.read_text(encoding="utf-8-sig"))
            if match is None:
                raise SystemExit(f"{cfg.name}: header has no 'Expected:' line")
            found.append(Model(spec, cfg, match.group(1)))
    return found


def verdict(java: str, jar: str, model: Model, workdir: Path) -> str | None:
    """The invariant TLC refuted, or None when it explored every state without an error."""
    run = subprocess.run(
        [java, "-XX:+UseParallelGC", "-cp", jar, "tlc2.TLC", "-noGenerateSpecTE", "-workers", "auto",
         "-metadir", str(workdir / model.cfg.stem), "-config", model.cfg.name, model.spec.name],
        cwd=SPECS, capture_output=True, text=True, check=False, timeout=_TIMEOUT_SECONDS)
    if (violated := _VIOLATED.search(run.stdout)) is not None:
        return violated.group(1)
    if _CLEAN in run.stdout:
        return None
    raise SystemExit(f"{model.cfg.name}: TLC did not finish:\n{run.stdout[-4000:]}{run.stderr[-2000:]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--jar", default=os.environ.get("TLA2TOOLS_JAR"), help="path to tla2tools.jar")
    parser.add_argument("--java", default=os.environ.get("JAVA", "java"), help="java executable")
    args = parser.parse_args(argv)
    if not args.jar:
        parser.error("pass --jar or set TLA2TOOLS_JAR (https://github.com/tlaplus/tlaplus/releases)")
    failed = 0
    with tempfile.TemporaryDirectory(prefix="tlc-") as tmp:
        for model in models():
            got = verdict(args.java, args.jar, model, Path(tmp))
            ok = got == model.expected
            failed += not ok
            want = f"{model.expected} violated" if model.expected else "no error"
            seen = f"{got} violated" if got else "no error"
            print(f"{'ok  ' if ok else 'FAIL'} {model.cfg.name}: expected {want}, TLC found {seen}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
