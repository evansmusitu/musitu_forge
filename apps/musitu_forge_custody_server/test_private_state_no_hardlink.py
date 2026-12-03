"""Custody publication must work on filesystems that cannot create hard links.

Found by the live authenticated e2e qualification on 2026-12-03: on a Modal Volume v1
(the pilot's state volume) link(2) fails with EPERM and renameat2(RENAME_NOREPLACE)
with EINVAL (mft-axiom-build runs 47058302755 and 47060979797), so every upload
initiation failed. These tests reproduce that filesystem by making os.link fail with
EPERM, and run the whole upload HTTP suite on it.
"""
from __future__ import annotations

import errno
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from . import test_upload_http_api as upload_suite
from .private_state_io import publish_private_bytes

_REAL_FSYNC = os.fsync


def _no_hard_links(*_args, **_kwargs):
    raise PermissionError(errno.EPERM, "Operation not permitted")


def _private_dir(root: Path) -> Path:
    path = root / "state"
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)
    return path


def _residue(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.name.startswith(".tmp-"))


class PublishWithoutHardLinksTests(unittest.TestCase):
    def test_new_file_is_published_completely_and_privately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("os.link", side_effect=_no_hard_links):
            directory = _private_dir(Path(tmp))
            target = directory / "record.json"
            publish_private_bytes(target, b'{"a":1}\n')
            self.assertEqual(target.read_bytes(), b'{"a":1}\n')
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(_residue(directory), [])

    def test_existing_file_is_never_clobbered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("os.link", side_effect=_no_hard_links):
            directory = _private_dir(Path(tmp))
            target = directory / "receipt.json"
            publish_private_bytes(target, b"first\n")
            with self.assertRaises(FileExistsError):
                publish_private_bytes(target, b"second\n")
            self.assertEqual(target.read_bytes(), b"first\n")
            self.assertEqual(_residue(directory), [])

    def test_concurrent_publishers_of_one_name_have_exactly_one_winner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch("os.link", side_effect=_no_hard_links):
            directory = _private_dir(Path(tmp))
            target = directory / "chunk.bin"
            outcomes: list[str] = []
            barrier = threading.Barrier(8)

            def publish(index: int) -> None:
                barrier.wait()
                try:
                    publish_private_bytes(target, f"writer-{index}\n".encode())
                    outcomes.append(f"won:{index}")
                except FileExistsError:
                    outcomes.append("exists")

            threads = [threading.Thread(target=publish, args=(i,)) for i in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=20)
            winners = [o for o in outcomes if o.startswith("won:")]
            self.assertEqual(len(outcomes), 8)
            self.assertEqual(len(winners), 1, outcomes)
            self.assertEqual(target.read_bytes(), f"writer-{winners[0].split(':')[1]}\n".encode())
            self.assertEqual(_residue(directory), [])

    def test_other_link_failures_still_propagate(self) -> None:
        def no_space(*_args, **_kwargs):
            raise OSError(errno.ENOSPC, "No space left on device")

        with tempfile.TemporaryDirectory() as tmp, patch("os.link", side_effect=no_space):
            directory = _private_dir(Path(tmp))
            with self.assertRaises(OSError) as caught:
                publish_private_bytes(directory / "record.json", b"x")
            self.assertEqual(caught.exception.errno, errno.ENOSPC)
            self.assertFalse((directory / "record.json").exists())
            self.assertEqual(_residue(directory), [])

    def test_unsupported_directory_fsync_is_tolerated(self) -> None:
        def fsync(fd: int) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "Invalid argument")
            _REAL_FSYNC(fd)

        with tempfile.TemporaryDirectory() as tmp, patch("os.fsync", side_effect=fsync):
            directory = _private_dir(Path(tmp))
            publish_private_bytes(directory / "record.json", b"x")
            self.assertEqual((directory / "record.json").read_bytes(), b"x")


class UploadHttpSuiteWithoutHardLinksTests(upload_suite.UploadHttpApiTests):
    """Every upload HTTP test, on a filesystem without hard links."""

    def run(self, result=None):
        with patch("os.link", side_effect=_no_hard_links):
            return super().run(result)


if __name__ == "__main__":
    unittest.main()
