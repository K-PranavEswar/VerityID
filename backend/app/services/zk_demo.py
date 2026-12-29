"""Administrator-triggered isolated cryptographic regression demonstration."""

import json
import os
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

from fastapi import HTTPException
from filelock import FileLock, Timeout

from ..config import BACKEND
from ..database import now

DIRECTORY = BACKEND / "data" / "zk-demo"


def status():
    path = DIRECTORY / "status.json"
    if not path.exists():
        return {
            "state": "Idle",
            "message": "No demonstration has been run.",
            "scenarios": [],
        }
    return json.loads(path.read_text())


def save(value):
    temporary = DIRECTORY / "status.tmp"
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(DIRECTORY / "status.json")


def run():
    DIRECTORY.mkdir(parents=True, exist_ok=True)
    lock = FileLock(DIRECTORY / "run.lock", timeout=0, thread_local=False)
    try:
        lock.acquire()
    except Timeout:
        raise HTTPException(409, "A cryptographic demonstration is already running")
    save(
        {
            "state": "Running",
            "message": "Real proofs are running against a disposable database and separate Ethereum node.",
            "scenarios": [],
        }
    )

    def work():
        try:
            report = DIRECTORY / "results.xml"
            report.unlink(missing_ok=True)
            env = dict(os.environ)
            env.pop("SSLKEYLOGFILE", None)
            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "tests/test_zk.py",
                    "-q",
                    "--tb=no",
                    "--junitxml=" + str(report),
                ],
                cwd=BACKEND,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            scenarios = []
            if report.exists():
                for case in ET.parse(report).getroot().iter("testcase"):
                    failed = (
                        case.find("failure") is not None
                        or case.find("error") is not None
                    )
                    scenarios.append(
                        {
                            "scenario": case.attrib["name"]
                            .removeprefix("test_")
                            .replace("_", " "),
                            "result": "Failed"
                            if failed
                            else "Skipped"
                            if case.find("skipped") is not None
                            else "Passed",
                            "duration_seconds": float(case.attrib.get("time", 0)),
                        }
                    )
                # Only retain scenario outcomes; discard diagnostic test payloads.
                report.unlink()
            passed = process.returncode == 0 and bool(scenarios)
            save(
                {
                    "state": "Passed" if passed else "Failed",
                    "message": "All cryptographic scenarios passed."
                    if passed
                    else "A scenario or test prerequisite failed. Run the Phase 6 test command locally for diagnostics.",
                    "completed_at": now().isoformat(),
                    "scenarios": scenarios,
                }
            )
        except Exception:
            save(
                {
                    "state": "Failed",
                    "message": "The isolated test process could not complete.",
                    "scenarios": [],
                }
            )
        finally:
            lock.release(force=True)

    threading.Thread(target=work, daemon=True).start()
    return {
        "message": "Isolated cryptographic demonstration started. Refresh results in a few minutes."
    }
