"""Reproducible mocked unit tests for experiments/p74e_resource_validation.py.

Covers workload deadlines, pinned CPU sensor non-substitution, deadline-bounded
RAM ack reads, unified RAM/swap safety guards, exclusive disk creation & mount
identity verification, post-cleanup PASS gating, SMTP multiset reconciliation,
scenario-identity completion reporting, and startup/interrupt summary preservation.
No physical stress workloads are executed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments"))

import db as lab_db
import p74e_resource_validation as p74e

GIB = 1024**3
MIB = 1024**2


def _cpu_args(**overrides) -> argparse.Namespace:
    base = dict(
        temp_abort_c=78.0,
        cpu_burst_max_s=10.0,
        cpu_recur_max_s=10.0,
        cpu_workers=1,
        no_real_recurrence=False,
        mail_from="aiops-lab@aiops.local",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _ram_args(**overrides) -> argparse.Namespace:
    base = dict(
        ram_min_avail_gib=1.6,
        ram_max_alloc_gib=9.0,
        ram_ack_timeout_s=1.0,
        ram_max_hold_s=15.0,
        mail_from="aiops-lab@aiops.local",
    )
    base.update(overrides)
    return argparse.Namespace(**base)


def _fake_stack(tmp: Path) -> dict:
    logs = tmp / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return {
        "dir": tmp,
        "db_path": tmp / "mock.db",
        "tokens_path": tmp / "tokens.json",
        "inbox_path": tmp / "inbox.jsonl",
        "api_url": "http://127.0.0.1:1",
        "api_port": 1,
        "smtp_port": 2,
        "env": {},
        "tokens": {"laptop-agent": "x", "esp32-bridge": "y"},
        "procs": [],
        "fhs": [],
        "logs": logs,
    }


def _dummy_exited_proc() -> MagicMock:
    m = MagicMock()
    m.pid = 99991
    m.poll.return_value = 0
    m.wait.return_value = 0
    m.stdin = None
    m.stdout = None
    return m


class TestP74EResourceValidation(unittest.TestCase):
    def test_cpu_worker_code_exits_on_own_deadline(self) -> None:
        t0 = time.monotonic()
        proc = subprocess.run(
            [sys.executable, "-c", p74e.CPU_WORKER_CODE, "0.25"],
            capture_output=True,
            timeout=3.0,
            check=False,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(proc.returncode, 0)
        self.assertLess(elapsed, 2.5)

    def test_pinned_cpu_temp_no_fallback_to_unrelated_sensor(self) -> None:
        both = {
            "coretemp": [SimpleNamespace(label="Package id 0", current=48.0)],
            "acpitz": [SimpleNamespace(label="", current=28.0)],
        }
        only_acpi = {
            "acpitz": [SimpleNamespace(label="", current=28.0)],
        }
        with patch.object(p74e.psutil, "sensors_temperatures", return_value=both):
            val, src = p74e.read_cpu_temp_detail()
            self.assertEqual(val, 48.0)
            self.assertEqual(src, "coretemp:Package id 0[0]")
            self.assertEqual(p74e.read_pinned_cpu_temp(src), 48.0)
        with patch.object(p74e.psutil, "sensors_temperatures", return_value=only_acpi):
            self.assertIsNone(p74e.read_pinned_cpu_temp("coretemp:Package id 0[0]"))

    def test_run_real_cpu_aborts_if_pinned_sensor_lost(self) -> None:
        calls = {"pinned": 0}

        def fake_temp(pinned_src=None):
            if pinned_src is None:
                return 46.0, "coretemp:Package id 0[0]"
            calls["pinned"] += 1
            if calls["pinned"] == 1:
                return 46.0, "coretemp:Package id 0[0]"
            return None, None

        def fake_wait_ticket(db_path, cat, status, timeout_s, poll_cb=None):
            if poll_cb:
                poll_cb()
            return None

        with tempfile.TemporaryDirectory(prefix="p74e_cpu_pin_") as td:
            tmp = Path(td)
            with (
                patch.object(p74e, "read_cpu_temp_detail", side_effect=fake_temp),
                patch.object(p74e, "start_stack", return_value=_fake_stack(tmp)),
                patch.object(p74e, "wait_for_healthy_agent", return_value={"cpu": 15.0, "ram": 30.0, "disk": 20.0, "temp": 46.0}),
                patch.object(p74e, "wait_ticket_status", side_effect=fake_wait_ticket),
                patch.object(p74e.subprocess, "Popen", return_value=_dummy_exited_proc()),
            ):
                rec = p74e.run_real_cpu(tmp, _cpu_args())
        self.assertEqual(rec["status"], "ABORTED_TEMP_UNAVAILABLE")
        self.assertEqual(rec["pinned_temp_source"], "coretemp:Package id 0[0]")
        self.assertTrue(rec["cleanup_ok"])

    def test_run_real_cpu_independent_burst_deadline(self) -> None:
        clock = [100.0]

        def fake_mono() -> float:
            return clock[0]

        def fake_wait_ticket(db_path, cat, status, timeout_s, poll_cb=None):
            clock[0] += 25.0
            if poll_cb:
                poll_cb()
            return None

        with tempfile.TemporaryDirectory(prefix="p74e_cpu_dl_") as td:
            tmp = Path(td)
            with (
                patch.object(p74e.time, "monotonic", side_effect=fake_mono),
                patch.object(p74e, "read_cpu_temp_detail", return_value=(48.0, "coretemp:Package id 0[0]")),
                patch.object(p74e, "start_stack", return_value=_fake_stack(tmp)),
                patch.object(p74e, "wait_for_healthy_agent", return_value={"cpu": 15.0, "ram": 30.0, "disk": 20.0, "temp": 48.0}),
                patch.object(p74e, "wait_ticket_status", side_effect=fake_wait_ticket),
                patch.object(p74e.subprocess, "Popen", return_value=_dummy_exited_proc()),
            ):
                rec = p74e.run_real_cpu(tmp, _cpu_args(cpu_burst_max_s=10.0))
        self.assertEqual(rec["status"], "FAIL")
        self.assertIn("CPU_BURST_DEADLINE", rec["error"])
        self.assertTrue(rec["cleanup_ok"])
        self.assertEqual(rec["workers_alive_after_cleanup"], 0)

    def test_ram_read_line_deadline_partial_bytes_eof_and_coalesced(self) -> None:
        # Partial bytes without newline must time out
        r_fd, w_fd = os.pipe()
        try:
            os.set_blocking(r_fd, False)
            os.write(w_fd, b"OK")
            t0 = time.monotonic()
            with self.assertRaises(TimeoutError) as ctx:
                p74e._read_line_deadline(r_fd, bytearray(), timeout_s=0.18)
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertIn("partial_bytes=2", str(ctx.exception))
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # Coalesced lines preserved across calls
        r_fd, w_fd = os.pipe()
        try:
            os.set_blocking(r_fd, False)
            buf = bytearray()
            os.write(w_fd, b"OK 1\nOK 2\n")
            self.assertEqual(p74e._read_line_deadline(r_fd, buf, timeout_s=1.0), "OK 1")
            self.assertEqual(p74e._read_line_deadline(r_fd, buf, timeout_s=1.0), "OK 2")
            # EOF with incomplete bytes raises EOFError
            os.write(w_fd, b"OK")
            os.close(w_fd)
            w_fd = -1
            with self.assertRaises(EOFError):
                p74e._read_line_deadline(r_fd, buf, timeout_s=1.0)
        finally:
            os.close(r_fd)
            if w_fd != -1:
                os.close(w_fd)

        # Oversize line without newline rejected
        r_fd, w_fd = os.pipe()
        try:
            os.set_blocking(r_fd, False)
            os.write(w_fd, b"X" * 80)
            with self.assertRaises(RuntimeError) as ctx:
                p74e._read_line_deadline(r_fd, bytearray(), timeout_s=1.0, max_bytes=32)
            self.assertIn("RAM_ACK_OVERSIZE", str(ctx.exception))
        finally:
            os.close(r_fd)
            os.close(w_fd)

    def test_run_real_ram_ack_timeout_cleans_up_child(self) -> None:
        real_popen = subprocess.Popen
        hang_code = (
            "import sys, time\n"
            "sys.stdin.readline()\n"
            "sys.stdout.write('OK')\n"
            "sys.stdout.flush()\n"
            "time.sleep(15)\n"
        )

        def fake_popen(cmd, *a, **kw):
            if any("agent.py" in str(x) for x in cmd):
                return _dummy_exited_proc()
            return real_popen([sys.executable, "-u", "-c", hang_code], *a, **kw)

        vm_ok = SimpleNamespace(total=16 * GIB, available=10 * GIB, percent=37.5)
        with tempfile.TemporaryDirectory(prefix="p74e_ram_to_") as td:
            tmp = Path(td)
            with (
                patch.object(p74e.psutil, "virtual_memory", return_value=vm_ok),
                patch.object(p74e.psutil, "swap_memory", return_value=SimpleNamespace(used=0)),
                patch.object(p74e, "start_stack", return_value=_fake_stack(tmp)),
                patch.object(p74e, "wait_for_healthy_agent", return_value={"cpu": 10.0, "ram": 37.5, "disk": 20.0, "temp": 45.0}),
                patch.object(p74e.subprocess, "Popen", side_effect=fake_popen),
            ):
                t0 = time.monotonic()
                rec = p74e.run_real_ram(tmp, _ram_args(ram_ack_timeout_s=1.0))
                self.assertLess(time.monotonic() - t0, 6.0)
        self.assertEqual(rec["status"], "ABORTED_ACK_TIMEOUT")
        self.assertFalse(rec["allocator_alive_after_cleanup"])
        self.assertTrue(rec["cleanup_ok"])

    def test_ram_guards_before_accept_and_exact_same_floor_in_hold(self) -> None:
        floor = int(1.6 * GIB)
        swap_lim = 256 * MIB
        with self.assertRaises(RuntimeError):
            p74e._check_ram_safety(avail_bytes=floor - 1, swap_delta_bytes=0, floor_bytes=floor, swap_delta_limit_bytes=swap_lim, phase="hold")
        with self.assertRaises(RuntimeError):
            p74e._check_ram_safety(avail_bytes=floor + 10 * MIB, swap_delta_bytes=0, floor_bytes=floor, swap_delta_limit_bytes=swap_lim, phase="pre_alloc", step_bytes=128 * MIB)
        with self.assertRaises(RuntimeError):
            p74e._check_ram_safety(avail_bytes=floor + 2 * GIB, swap_delta_bytes=swap_lim + 1, floor_bytes=floor, swap_delta_limit_bytes=swap_lim, phase="alloc_observe")

        # Target pct=88% MUST be rejected if avail < floor or swap_delta > limit
        def _run_case(vms: list, swaps: list, hold_cb_vm=None) -> dict:
            real_popen = subprocess.Popen
            vm_idx = {"i": 0}
            sw_idx = {"i": 0}

            def next_vm():
                v = vms[min(vm_idx["i"], len(vms) - 1)]
                vm_idx["i"] += 1
                return v

            def next_sw():
                s = swaps[min(sw_idx["i"], len(swaps) - 1)]
                sw_idx["i"] += 1
                return s

            def fake_popen(cmd, *a, **kw):
                if any("agent.py" in str(x) for x in cmd):
                    return _dummy_exited_proc()
                return real_popen(
                    [sys.executable, "-u", "-c", "import sys\nfor _ in sys.stdin: print('BYE', flush=True); break\n"],
                    *a, **kw,
                )

            def fake_wait_ticket(db_path, cat, status, timeout_s, poll_cb=None):
                if hold_cb_vm is not None and poll_cb is not None:
                    vms.append(hold_cb_vm)
                    vm_idx["i"] = len(vms) - 1
                    poll_cb()
                return None

            with tempfile.TemporaryDirectory(prefix="p74e_ram_g_") as td:
                tmp = Path(td)
                with (
                    patch.object(p74e.psutil, "virtual_memory", side_effect=next_vm),
                    patch.object(p74e.psutil, "swap_memory", side_effect=next_sw),
                    patch.object(p74e, "start_stack", return_value=_fake_stack(tmp)),
                    patch.object(p74e, "wait_for_healthy_agent", return_value={"cpu": 10.0, "ram": 37.5, "disk": 20.0, "temp": 45.0}),
                    patch.object(p74e, "wait_ticket_status", side_effect=fake_wait_ticket),
                    patch.object(p74e.subprocess, "Popen", side_effect=fake_popen),
                ):
                    return p74e.run_real_ram(tmp, _ram_args())

        vm_preflight = SimpleNamespace(total=16 * GIB, available=10 * GIB, percent=37.5)
        rec_avail = _run_case(
            [vm_preflight, SimpleNamespace(total=16 * GIB, available=int(1.5 * GIB), percent=88.0)],
            [SimpleNamespace(used=0)],
        )
        self.assertEqual(rec_avail["status"], "ABORTED_SAFETY_GUARD")
        self.assertIn("alloc_observe", rec_avail["error"])

        rec_swap = _run_case(
            [vm_preflight, SimpleNamespace(total=16 * GIB, available=int(2.0 * GIB), percent=88.0)],
            [SimpleNamespace(used=0), SimpleNamespace(used=300 * MIB)],
        )
        self.assertEqual(rec_swap["status"], "ABORTED_SAFETY_GUARD")
        self.assertIn("swap_delta", rec_swap["error"])

        # Hold enforces exact same floor (1.54 GiB < 1.60 GiB must abort, no 128 MiB slack)
        rec_hold = _run_case(
            [vm_preflight, SimpleNamespace(total=16 * GIB, available=int(1.7 * GIB), percent=88.0)],
            [SimpleNamespace(used=0)],
            hold_cb_vm=SimpleNamespace(total=16 * GIB, available=int(1.54 * GIB), percent=88.0),
        )
        self.assertEqual(rec_hold["status"], "ABORTED_SAFETY_GUARD")
        self.assertIn("hold avail=", rec_hold["error"])

    def test_disk_exclusive_create_budget_deadline_mount_identity_and_unlink(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p74e_disk_") as td:
            tmp = Path(td)
            st = os.stat(tmp)
            mnt_id = {
                "raw_path": str(tmp),
                "resolved_path": str(tmp),
                "st_dev": int(st.st_dev),
                "st_ino": int(st.st_ino),
                "mountinfo": None,
                "total_bytes": 256 * MIB,
            }
            # Existing file must never be overwritten
            sentinel = tmp / "collide.bin"
            sentinel.write_bytes(b"KEEP_ME")
            with patch.object(p74e, "_verify_mount_identity", return_value=None):
                with self.assertRaises(FileExistsError):
                    p74e._create_unique_filler(
                        mnt_id, "r1", 1, max_write_bytes=2 * MIB, fill_timeout_s=5.0, name_override="collide.bin"
                    )
            self.assertEqual(sentinel.read_bytes(), b"KEEP_ME")

            # Mismatched inode refuses unlink
            fake_entry = {"path": sentinel, "name": "collide.bin", "ident": (0, 0), "mount_identity": mnt_id}
            with patch.object(p74e, "_verify_mount_identity", return_value=None):
                self.assertFalse(p74e._safe_unlink_owned_filler(fake_entry))
            self.assertTrue(sentinel.exists())

            # Write-byte budget exceeded cleans up partial file
            with (
                patch.object(p74e, "_verify_mount_identity", return_value=None),
                patch.object(p74e.psutil, "disk_usage", return_value=SimpleNamespace(percent=50.0, total=256 * MIB)),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    p74e._create_unique_filler(mnt_id, "r1", 1, max_write_bytes=2 * MIB, fill_timeout_s=5.0)
            self.assertIn("DISK_BUDGET_EXCEEDED", str(ctx.exception))
            self.assertEqual([p.name for p in tmp.iterdir()], ["collide.bin"])

            # Fill deadline exceeded cleans up partial file
            clock = [10.0]

            def tick():
                val = clock[0]
                clock[0] += 10.0
                return val

            with (
                patch.object(p74e, "_verify_mount_identity", return_value=None),
                patch.object(p74e.time, "monotonic", side_effect=tick),
                patch.object(p74e.psutil, "disk_usage", return_value=SimpleNamespace(percent=50.0, total=256 * MIB)),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    p74e._create_unique_filler(mnt_id, "r1", 1, max_write_bytes=16 * MIB, fill_timeout_s=5.0)
            self.assertIn("DISK_FILL_DEADLINE", str(ctx.exception))
            self.assertEqual([p.name for p in tmp.iterdir()], ["collide.bin"])

            # Mount identity change detected
            exp_mi = {
                "raw_path": str(tmp),
                "resolved_path": str(tmp),
                "st_dev": int(st.st_dev),
                "st_ino": int(st.st_ino),
                "mountinfo": {"mount_id": "10", "major_minor": "7:0", "root": "/", "fs_type": "ext4", "mount_source": "/dev/loop0"},
            }
            changed = {"mount_id": "99", "major_minor": "7:1", "root": "/", "fs_type": "ext4", "mount_source": "/dev/loop1"}
            with (
                patch.object(p74e.os.path, "ismount", return_value=True),
                patch.object(p74e, "_lookup_mountinfo", return_value=changed),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    p74e._verify_mount_identity(exp_mi)
            self.assertIn("MOUNT_IDENTITY_CHANGED", str(ctx.exception))

    def test_cleanup_failure_prevents_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p74e_cln_") as td:
            tmp = Path(td)
            bad_teardown = {"ok": False, "alive_pids": [42424], "close_errors": []}
            with (
                patch.object(p74e, "read_cpu_temp_detail", return_value=(46.0, "coretemp:Package id 0[0]")),
                patch.object(p74e, "start_stack", return_value=_fake_stack(tmp)),
                patch.object(p74e, "teardown_stack", return_value=bad_teardown),
                patch.object(p74e, "wait_for_healthy_agent", return_value={"cpu": 15.0, "ram": 30.0, "disk": 20.0, "temp": 46.0}),
                patch.object(p74e, "wait_ticket_status", return_value={"id": 1, "status": "OPEN"}),
                patch.object(p74e, "wait_smtp_sent", return_value=None),
                patch.object(p74e, "get_ticket_state_seq", return_value=["OPENED", "RECOVERED", "REOPENED", "RECOVERED"]),
                patch.object(p74e, "check_outbox_and_smtp", return_value={"ok": True}),
                patch.object(p74e, "reconcile_smtp_inbox", return_value={"ok": True}),
                patch.object(p74e.subprocess, "Popen", return_value=_dummy_exited_proc()),
            ):
                rec = p74e.run_real_cpu(tmp, _cpu_args())
        self.assertEqual(rec["status"], "FAIL")
        self.assertFalse(rec["cleanup_ok"])
        self.assertIn("CLEANUP_FAILED", rec["error"])

        ov, _, _, _ = p74e.compute_overall(
            track="cpu",
            results=[{"case": "real_cpu", "status": "PASS", "recurrence_tested": True, "cleanup_ok": False}],
            core_unchanged=True,
            db_unchanged=True,
            track_a_inbox_reconcile=None,
            no_real_recurrence=False,
        )
        self.assertEqual(ov, "FAIL")

    def test_smtp_multiset_reconciliation_retained(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p74e_smtp_") as td:
            tmp = Path(td)
            dbp = tmp / "u.db"
            lab_db.init_db(str(dbp))
            conn = sqlite3.connect(str(dbp))
            body_open = "Ticket ID: 1\nEvent: OPENED\nDevice: synth-cpu\nCategory: cpu\nSeverity: high\nOwner: system\nEvidence: cpu=85.0%"
            body_rec = "Ticket ID: 1\nEvent: RECOVERED\nDevice: synth-cpu\nCategory: cpu\nSeverity: high\nOwner: system\nEvidence: cpu=25.0%"
            subj_open = "[AIOps][HIGH][OPENED] synth-cpu cpu (ticket #1)"
            subj_rec = "[AIOps][HIGH][RECOVERED] synth-cpu cpu (ticket #1)"
            for ev, subj, body in (("OPENED", subj_open, body_open), ("RECOVERED", subj_rec, body_rec), ("RECOVERED", subj_rec, body_rec)):
                conn.execute(
                    """INSERT INTO notification_outbox
                       (ticket_id, event_type, recipient_role, subject, body,
                        delivery_status, attempt_count, max_attempts, next_retry_at,
                        last_error, created_at, updated_at, sent_at)
                       VALUES (1, ?, 'system', ?, ?, 'SENT', 1, 3, 0, NULL, 1, 1, 2)""",
                    (ev, subj, body),
                )
            conn.commit()
            conn.close()

            def mk_rec(rcpt: str, subj: str, body: str) -> str:
                return json.dumps({
                    "ts": 1.0,
                    "mail_from": "<aiops-lab@aiops.local>",
                    "rcpt_to": [f"<{rcpt}>"],
                    "data": f"From: aiops-lab@aiops.local\nTo: {rcpt}\nSubject: {subj}\nContent-Type: text/plain; charset=\"utf-8\"\n\n{body}\n",
                })

            ok_p = tmp / "ok.jsonl"
            ok_p.write_text("\n".join([
                mk_rec("system@aiops.local", subj_open, body_open),
                mk_rec("system@aiops.local", subj_rec, body_rec),
                mk_rec("system@aiops.local", subj_rec, body_rec),
            ]) + "\n", encoding="utf-8")
            self.assertTrue(p74e.reconcile_smtp_inbox(dbp, ok_p)["ok"])

            dup_p = tmp / "dup.jsonl"
            dup_p.write_text(ok_p.read_text(encoding="utf-8") + mk_rec("system@aiops.local", subj_open, body_open) + "\n", encoding="utf-8")
            self.assertFalse(p74e.reconcile_smtp_inbox(dbp, dup_p)["ok"])

            rcpt_p = tmp / "rcpt.jsonl"
            rcpt_p.write_text("\n".join([
                mk_rec("hardware@aiops.local", subj_open, body_open),
                mk_rec("system@aiops.local", subj_rec, body_rec),
                mk_rec("system@aiops.local", subj_rec, body_rec),
            ]) + "\n", encoding="utf-8")
            self.assertFalse(p74e.check_outbox_and_smtp(dbp, rcpt_p, 1, ["OPENED", "RECOVERED", "RECOVERED"], "system", "synth-cpu", "cpu")["ok"])

    def test_completion_reporting_identities_and_ram_recurrence(self) -> None:
        synth_ok = [{"case": c, "status": "PASS", "cleanup_ok": True} for c in p74e.EXPECTED_TRACK_CASES["synth"]]
        ov, _, inc, sc = p74e.compute_overall(
            track="synth", results=synth_ok, core_unchanged=True, db_unchanged=True,
            track_a_inbox_reconcile={"ok": True}, no_real_recurrence=False,
        )
        self.assertEqual(ov, "PASS")
        self.assertEqual(inc, [])
        self.assertEqual(sc["missing"], [])

        # Same count (6) but duplicate cpu + missing disk MUST fail
        dup_synth = list(synth_ok)
        dup_synth[2] = {"case": "synth_cpu", "status": "PASS", "cleanup_ok": True}
        ov_dup, _, _, sc_dup = p74e.compute_overall(
            track="synth", results=dup_synth, core_unchanged=True, db_unchanged=True,
            track_a_inbox_reconcile={"ok": True}, no_real_recurrence=False,
        )
        self.assertEqual(ov_dup, "FAIL")
        self.assertIn("synth_disk", sc_dup["missing"])
        self.assertIn("synth_cpu", sc_dup["duplicates"])

        # Real RAM single-cycle pass MUST report PARTIAL
        ov_ram, _, inc_ram, _ = p74e.compute_overall(
            track="ram",
            results=[{"case": "real_ram", "status": "PASS", "recurrence_tested": False, "cleanup_ok": True}],
            core_unchanged=True,
            db_unchanged=True,
            track_a_inbox_reconcile=None,
            no_real_recurrence=False,
        )
        self.assertEqual(ov_ram, "PARTIAL")
        self.assertIn("real_ram:real_recurrence_not_tested", inc_ram)

        # Full track=all with RAM missing real recurrence MUST be PARTIAL
        all_res = synth_ok + [
            {"case": "real_cpu", "status": "PASS", "recurrence_tested": True, "cleanup_ok": True},
            {"case": "real_ram", "status": "PASS", "recurrence_tested": False, "cleanup_ok": True},
            {"case": "real_disk", "status": "PASS", "recurrence_tested": True, "cleanup_ok": True},
        ]
        ov_all, _, inc_all, _ = p74e.compute_overall(
            track="all", results=all_res, core_unchanged=True, db_unchanged=True,
            track_a_inbox_reconcile={"ok": True}, no_real_recurrence=False,
        )
        self.assertEqual(ov_all, "PARTIAL")
        self.assertIn("real_ram:real_recurrence_not_tested", inc_all)

    def test_main_preserves_summary_on_startup_failure_and_interrupt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="p74e_main_") as td:
            runs_dir = Path(td)
            with (
                patch.object(p74e, "RUNS_DIR", runs_dir),
                patch.object(p74e, "check_compat", return_value=0),
                patch.object(p74e, "run_track_a", side_effect=RuntimeError("startup_boom")),
            ):
                rc = p74e.main(["--track", "synth"])
            self.assertEqual(rc, 1)
            sm = json.loads(next(runs_dir.glob("p74e_resources_*/summary.json")).read_text(encoding="utf-8"))
            self.assertEqual(sm["overall"], "FAIL")
            self.assertIn("startup_boom", sm["fatal_error"])
            self.assertFalse(sm["interrupted"])

        with tempfile.TemporaryDirectory(prefix="p74e_int_") as td:
            runs_dir = Path(td)
            with (
                patch.object(p74e, "RUNS_DIR", runs_dir),
                patch.object(p74e, "check_compat", return_value=0),
                patch.object(p74e, "run_track_a", side_effect=KeyboardInterrupt()),
            ):
                rc = p74e.main(["--track", "synth"])
            self.assertEqual(rc, 130)
            sm = json.loads(next(runs_dir.glob("p74e_resources_*/summary.json")).read_text(encoding="utf-8"))
            self.assertEqual(sm["overall"], "FAIL")
            self.assertTrue(sm["interrupted"])


if __name__ == "__main__":
    unittest.main()
