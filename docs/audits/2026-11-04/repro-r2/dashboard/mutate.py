"""Apply one mutation per copy of the code tree and run the test suite against it."""

import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

BASE = Path(__file__).parent
CODE = BASE / "code"
PY = "/tmp/claude-0/-home-jakub-Documents-Programowanie-EvilTwinDetector/ac96f1b3-9180-452a-a047-7e1b5dee45cf/scratchpad/src/.venv/bin/python"

M = [
    ("metrics_cap_removed", "runtime/writer.py", "METRIC_SAMPLES_PER_AP = 2_000", "METRIC_SAMPLES_PER_AP = 10**9"),
    ("first_seen_not_min", "runtime/writer.py", 'f"{column} = min(first_seen, excluded.first_seen)"', 'f"{column} = excluded.{column}"'),
    ("stale_after_x1000", "api/routes.py", "stale_after = max(15.0, 3 *", "stale_after = max(15.0, 3000 *"),
    ("evil_twin_threshold_strict", "correlation.py", "if score >= self.evil_twin_threshold:", "if score > self.evil_twin_threshold:"),
    ("suspicious_threshold_strict", "correlation.py", "if score >= self.suspicious_threshold:", "if score > self.suspicious_threshold:"),
    ("clock_delta_doubled", "detection/identity.py", "if abs(delta) < self.clock_skew_delta_ppm:", "if abs(delta) < 2 * self.clock_skew_delta_ppm:"),
    ("sequence_jump_never", "detection/identity.py", "if jumps <= profile.sequence_backward_jumps:", "if True:"),
    ("rssi_4sigma_dropped", "detection/identity.py", "tolerance = max(self.rssi_shift_db, 4.0 * (profile.rssi_stddev or 0.0))", "tolerance = self.rssi_shift_db"),
    ("unicast_storm_never", "detection/deauth.py", "if stats.unicast_rate_per_s >= self.unicast_rate_threshold:", "if False:"),
    ("ws_cursor_not_advanced", "api/routes.py", 'latest = rows[-1]["id"]', "latest = latest"),
    ("csv_list_cells_repr", "api/routes.py", 'return "|".join(str(item) for item in value)', "return str(value)"),
    ("metrics_newest_first", "runtime/reader.py", "        return rows[::-1]\n\n    def events(", "        return rows\n\n    def events("),
    ("alerts_order_by_id", "runtime/reader.py", "ORDER BY status = 'resolved', last_seen DESC", "ORDER BY id"),
    ("resolve_boundary", "runtime/writer.py", "WHERE status = 'open' AND last_seen < ?", "WHERE status = 'open' AND last_seen <= ?"),
    ("ssid_blanked_on_update", "runtime/writer.py", '"ssid": alert.ssid or current["ssid"],', '"ssid": alert.ssid,'),
    ("escalate_on_equal", "runtime/writer.py", "escalated = alert.classification.rank > previous.rank", "escalated = alert.classification.rank >= previous.rank"),
    ("score_not_max", "runtime/writer.py", "score = max(score, :score)", "score = :score"),
    ("event_dedupe_window", "runtime/writer.py", 'and observed_at - last["last_seen"] <= resolve_after', 'and observed_at - last["last_seen"] <= 0'),
    ("same_iface_guard_removed", "capture/adapter.py", "if self.interface == self.internal_interface:", "if False:"),
    ("root_guard_removed", "capture/adapter.py", "if os.geteuid() != 0:", "if False:"),
    ("internal_lost_not_raised", "capture/engine.py", "if settings.require_internal_connected and not self.adapter.internal_connected():", "if False:"),
    ("restore_managed_skipped", "capture/engine.py", "            if settings.restore_managed_on_exit:\n                self.adapter.restore_managed()", "            pass"),
    ("sensor_mode_replay", "runtime/sensor.py", '"mode": "live",', '"mode": "replay",'),
    ("events_offset_ignored", "runtime/reader.py", '{**params, "limit": limit, "offset": offset}', '{**params, "limit": limit, "offset": 0}'),
    ("ap_lowercase_dropped", "runtime/reader.py", '"SELECT * FROM access_points WHERE bssid = :bssid", {"bssid": bssid.lower()}', '"SELECT * FROM access_points WHERE bssid = :bssid", {"bssid": bssid}'),
    ("env_majority_min2", "detection/environment.py", "if support < max(2, ceil(len(present) * self.majority_ratio)):", "if support < ceil(len(present) * self.majority_ratio):"),
    ("hidden_ssid_decode", "features/frames.py", 'if not raw.strip(b"\\x00"):', "if not raw:"),
    ("episode_gap", "detection/deauth.py", "stats.last_seen - episode.last_seen > EPISODE_GAP_SECONDS", "stats.last_seen - episode.last_seen > 10 * EPISODE_GAP_SECONDS"),
]


def run(mutation):
    name, rel, old, new = mutation
    work = BASE / "mutants" / name
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(CODE, work)
    target = work / "src" / "wiguard" / rel
    text = target.read_text()
    count = text.count(old)
    if count != 1:
        return name, f"SKIP (pattern found {count}x)", ""
    target.write_text(text.replace(old, new))
    env = {**os.environ, "PYTHONPATH": str(work / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.run(
        [PY, "-m", "pytest", "-p", "no:cacheprovider", "-q", "-x", "--no-header", "-rf"],
        cwd=work, env=env, capture_output=True, text=True, timeout=600,
    )
    tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr[-200:]
    first_fail = next((l for l in proc.stdout.splitlines() if l.startswith("FAILED") or "::" in l and "FAIL" in l), "")
    status = "KILLED" if proc.returncode != 0 else "SURVIVED"
    shutil.rmtree(work)
    return name, status, tail + (" | " + first_fail if first_fail else "")


if __name__ == "__main__":
    only = set(sys.argv[1:])
    todo = [m for m in M if not only or m[0] in only]
    with ThreadPoolExecutor(max_workers=10) as pool:
        for name, status, tail in pool.map(run, todo):
            print(f"{status:9} {name:30} {tail}", flush=True)
