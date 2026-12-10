"""Run the demo steps and save ONLY successful output.

Usage (from the project root):
    python demo/run_demo.py              # steps that need no Docker apps
    python demo/run_demo.py --with-apps  # also DVWA steps (docker compose up -d first)

For every step: stderr is discarded; if the step fails (non-zero exit) nothing is
saved for it. Results go to demo_output/ (one file per step + demo_output.txt).
"""
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "demo_output"

NO_APP = [
    ("01_pipeline_test", "scanner/test_pipeline.py"),
    ("02_testbed_audit", "scanner/run_testbed_audit.py"),
    ("03_replay_audit_test", "scanner/test_replay_audit.py"),
    ("04_token_detection_test", "scanner/test_token_detection.py"),
    ("05_bwapp_adapter_test", "scanner/test_bwapp_adapter.py"),
    ("06_policy_audit_test", "scanner/test_policy_audit.py"),
    ("07_noisy_session_test", "eval/test_noisy_session_workflow.py"),
]
WITH_APP = [
    ("10_dvwa_pipeline", "scanner/pipeline.py --capture data/captured_alice2.json --level low"),
    ("11_dvwa_audit", "scanner/run_dvwa_audit.py"),
    ("12_dvwa_cross_site", "scanner/cross_site_test.py"),
]
# Existing result files worth showing, copied as-is
SAVED = ["results/ablation.md", "results/threshold_sweep.md", "results/ml_eval_notes.md",
         "results/verdict_definitions.md", "results/research_report.md",
         "reports_dual_dvwa/report.html", "reports_step21_dvwa/report.html"]


def main():
    steps = NO_APP + (WITH_APP if "--with-apps" in sys.argv else [])
    if OUT.exists():
        shutil.rmtree(OUT)
    OUT.mkdir()
    combined, ok, skipped = [], [], []
    for name, cmd in steps:
        try:
            r = subprocess.run([sys.executable, *cmd.split()], cwd=ROOT, capture_output=True,
                               text=True, timeout=900, encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            skipped.append(name); continue
        if r.returncode != 0:
            skipped.append(name); continue          # failed: save nothing
        text = r.stdout.strip() or "(completed successfully, no console output)"
        (OUT / f"{name}.txt").write_text(f"$ python {cmd}\n\n{text}\n", encoding="utf-8")
        combined.append(f"===== {name}: python {cmd} =====\n{text}\n")
        ok.append(name)
    for rel in SAVED:
        src = ROOT / rel
        if src.exists():
            dst = OUT / "saved_results"; dst.mkdir(exist_ok=True)
            shutil.copy(src, dst / f"{src.parent.name}_{src.name}")
    header = f"CSRFHunter demo output - {datetime.now():%Y-%m-%d %H:%M}\n\n"
    (OUT / "demo_output.txt").write_text(header + "\n".join(combined), encoding="utf-8")
    print(f"Saved {len(ok)} step(s) to {OUT}")
    if skipped:
        print("Not saved (failed or timed out, nothing recorded):", ", ".join(skipped))


if __name__ == "__main__":
    main()
