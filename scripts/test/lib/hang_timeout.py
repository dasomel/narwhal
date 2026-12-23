"""Wall-clock limit of the stub-based static checks (#1141).

It only stops a script that hangs; it is never the thing a check tests, so it is far above a normal run (a few seconds, well
under a minute) to survive a loaded machine. NARWHAL_TEST_TIMEOUT_SCALE (default 1) multiplies it for a slower one.
No retry on expiry: that would hide a real hang. A mutation that can loop for ever must be bounded by a stub (see the
`sleep`/`seq` stubs of check-cnpg-no-plaintext.py and check-db-password-rotation.py), not by this limit.
"""
import os

HANG_TIMEOUT = 180 * float(os.environ.get("NARWHAL_TEST_TIMEOUT_SCALE", "1"))
