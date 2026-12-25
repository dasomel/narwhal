"""Run independent check cases (the unmutated baseline and the mutations) in parallel.

The work is in subprocesses, so threads are enough. A case must use only its own temp dir and environment.
"""
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

from hang_timeout import HANG_TIMEOUT


class Failed(AssertionError):
    """The harness's own verdict (survived mutation, missing anchor, failed baseline); the message names the case."""


def write_exe(path, text):
    """Write a stub from a child process: a write descriptor held by this process would leak into a fork of another
    thread, and on Linux running the stub then fails with "Text file busy", which looks like a rejected mutation."""
    try:
        subprocess.run(['/bin/sh', '-c', 'cat >"$1" && chmod 755 "$1"', 'sh', str(path)], input=text, text=True, check=True,
                       timeout=HANG_TIMEOUT)
    except subprocess.SubprocessError as exc:  # the checks accept these as "mutation rejected"; a harness fault is not one
        raise RuntimeError(f'cannot write stub {path}') from exc


def run_cases(cases):
    """Run (name, thunk) cases; return their results in list order.

    The first failure stops the queued cases. The one raised is the first in list order, whatever finished first: the
    pool starts cases in that order, so every case before a failed one has run. An unexpected exception gets the name.
    """
    pool = ThreadPoolExecutor(max_workers=4)
    futures = [pool.submit(thunk) for _, thunk in cases]
    try:
        for done in as_completed(futures):
            if done.exception() is not None:
                break  # leave here: as_completed() is never told about a cancelled future and would wait for ever
    finally:
        pool.shutdown(cancel_futures=True)  # also on Ctrl-C: cancel the queued cases, wait for the running ones
    for (name, _), future in zip(cases, futures):
        error = None if future.cancelled() else future.exception()
        if isinstance(error, Failed):
            raise error
        if error is not None:
            raise RuntimeError(f'{name}: unexpected {type(error).__name__}') from error
    return [future.result() for future in futures]
