"""Wall-clock limit of the stub-based static checks (#1141).

It only stops a script that hangs; it is never the thing a check tests, so it is far above a normal run (a few seconds, well
under a minute) to survive a loaded machine. NARWHAL_TEST_TIMEOUT_SCALE (default 1) multiplies it for a slower one.
No retry on expiry: that would hide a real hang. A mutation that can loop for ever must be bounded by a stub (see the
`sleep`/`seq` stubs of check-cnpg-no-plaintext.py and check-db-password-rotation.py), not by this limit.
"""
import os

_raw = os.environ.get("NARWHAL_TEST_TIMEOUT_SCALE", "1")
try:
    _scale = float(_raw)
except ValueError:
    _scale = 0.0
if not 0 < _scale < float("inf"):  # also rejects nan
    raise SystemExit(f"NARWHAL_TEST_TIMEOUT_SCALE must be a finite number above 0, got {_raw!r}")

HANG_TIMEOUT = 180 * _scale
# The wait limit (--timeout or *_TIMEOUT, whole seconds) to give a script under test whose run is expected to succeed: a small
# one there fails on a slow machine. Below HANG_TIMEOUT, so a script that does give up reports it itself.
SUCCESS_WAIT = str(max(1, int(HANG_TIMEOUT // 3)))
