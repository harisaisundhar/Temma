import json
import subprocess

from bench import report


def test_result_rollup_records_reproduction_provenance(tmp_path, monkeypatch):
    (tmp_path / "microsuite.json").write_text(
        json.dumps({"command": "micro", "date": "2026-11-27", "summary": {"safe_accepted_value": "1/1"}})
    )
    (tmp_path / "mcp_suite.json").write_text(
        json.dumps(
            {"command": "mcp", "date": "2026-11-27", "planner": "scripted", "summary": {}, "annotation_check": {}}
        )
    )
    (tmp_path / "latency.json").write_text(
        json.dumps(
            {
                "command": "latency",
                "date": "2026-11-27T00:00:00+00:00",
                "n": 1,
                "machine": "test",
                "modes": {"value": {"by_size": []}, "boolean": {"by_size": []}},
            }
        )
    )
    monkeypatch.setattr(report, "RESULTS", tmp_path)
    monkeypatch.setattr(report, "offline_chart", lambda *_: None)

    report.main()

    provenance = json.loads((tmp_path / "results.json").read_text())["provenance"]
    assert provenance["git_sha"]
    branch = subprocess.check_output(["git", "branch", "--show-current"], cwd=report.ROOT, text=True).strip()
    assert provenance["git_branch"] == branch
    assert isinstance(provenance["source_tree_dirty"], bool)
    assert len(provenance["uv_lock_sha256"]) == 64
    assert provenance["python"].startswith("3.12.")
    assert provenance["z3"] == "5.4.1"
