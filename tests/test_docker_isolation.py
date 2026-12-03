"""Docker integration tests for the harness sandbox.

Marked `docker`: they need a Docker daemon and the scanner image,
so they skip cleanly where Docker is unavailable. Run them on a
machine with Docker before relying on the harness:

    python -m pytest -m docker

They assert the isolation properties the harness promises: with
--network none the container cannot reach the network, and the
target mount is read-only even for a process inside the sandbox.

Every negative assertion here is paired with a positive control: a
plain run with the same flags must succeed and produce its marker
output first. Without that control, a container that never started
(docker rejecting the run) would satisfy "returncode != 0" and the
isolation tests would pass vacuously — which is exactly what hid a
broken production invocation from CI until 2026-12-02.
"""
import os
import shutil
import subprocess

import pytest

pytestmark = pytest.mark.docker

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BASE_FLAGS = [
    "--network", "none", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges",
]


def _docker(*args, **kw):
    kw.setdefault("timeout", 120)
    return subprocess.run(["docker", *args], capture_output=True,
                          text=True, **kw)


def _run(image, *args, **kw):
    return _docker("run", "--rm", *BASE_FLAGS,
                   "--user", f"{os.getuid()}:{os.getgid()}",
                   image, *args, **kw)


def _positive_control(image):
    """The sandbox must actually run a trivial command."""
    proc = _run(image, "bash", "-c", "echo secute-control-ok")
    assert proc.returncode == 0, (
        f"positive control failed; the sandbox cannot run at all: "
        f"{proc.stderr.strip()[-500:]}")
    assert "secute-control-ok" in proc.stdout


@pytest.fixture(scope="module")
def scanner_image():
    if not shutil.which("docker"):
        pytest.skip("docker CLI not available")
    if _docker("info").returncode != 0:
        pytest.skip("docker daemon not available")
    if _docker("image", "inspect", "secute-scanner").returncode != 0:
        build = _docker(
            "build", "-f", os.path.join(ROOT, "harness",
                                        "Dockerfile.scanner"),
            "-t", "secute-scanner", os.path.join(ROOT, "harness"),
            timeout=1800)
        if build.returncode != 0:
            pytest.skip("scanner image build failed")
    return "secute-scanner"


def test_network_is_cut(scanner_image):
    _positive_control(scanner_image)
    proc = _run(scanner_image, "bash", "-c",
                "curl -sS --max-time 5 https://example.com >/dev/null")
    assert proc.returncode != 0
    # The failure must be the network being unreachable, not the
    # container failing to start.
    assert "Error response from daemon" not in proc.stderr


def test_target_mount_is_read_only(scanner_image, tmp_path):
    _positive_control(scanner_image)
    target = tmp_path / "target"
    target.mkdir()
    (target / "a.txt").write_text("x", encoding="utf-8")
    proc = _docker(
        "run", "--rm", *BASE_FLAGS, "--read-only",
        "--user", f"{os.getuid()}:{os.getgid()}",
        "-v", f"{target}:/target:ro",
        scanner_image, "bash", "-c",
        "echo pwned > /target/a.txt")
    assert proc.returncode != 0
    assert "Error response from daemon" not in proc.stderr
    assert (target / "a.txt").read_text(encoding="utf-8") == "x"


def test_run_container_produces_tool_outputs(scanner_image, tmp_path):
    """End to end through the production invocation: the seccheck
    binary's own container run must leave per-tool exit records in
    the output directory. If docker rejects the production flag
    set, this fails even though every unit test passes."""
    binary = os.path.join(ROOT, "harness-rs", "target", "release",
                          "seccheck")
    if not os.path.exists(binary):
        pytest.skip("seccheck binary not built "
                    "(cargo build --release in harness-rs)")

    target = tmp_path / "target"
    target.mkdir()
    (target / "app.py").write_text("print('hello')\n", encoding="utf-8")
    out_base = tmp_path / "out"
    proc = subprocess.run(
        [binary, "run", "--target", str(target), "--profile", "repo",
         "--out", str(out_base), "--network", "none",
         "--timeout", "600"],
        capture_output=True, text=True, timeout=900)
    assert proc.returncode == 0, (
        f"seccheck run failed: {proc.stdout[-300:]} "
        f"{proc.stderr[-300:]}")
    runs = [p for p in out_base.iterdir() if p.is_dir()]
    assert len(runs) == 1
    out_dir = runs[0]
    assert (out_dir / "gitleaks.exit").exists(), (
        "scan script never ran; container log tail: "
        f"{(out_dir / 'container.log').read_text()[-500:]}")
    assert (out_dir / "versions.txt").exists()
