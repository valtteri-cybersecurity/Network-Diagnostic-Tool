"""Safe, bounded reading of small local files."""

import os
import stat

class UnsafeFileError(Exception):
    """The path is not a regular file, or a symbolic link points elsewhere than allowed."""


class FileSizeLimitError(Exception):
    """The file is larger than the allowed number of bytes."""


def open_regular(path: str) -> int:
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise UnsafeFileError
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise UnsafeFileError
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def read_and_close(descriptor: int, max_bytes: int) -> str:
    """Read at most max_bytes as UTF-8 from an open descriptor, then close it.

    Raises FileSizeLimitError when the file is larger and UnicodeDecodeError
    for invalid UTF-8. The descriptor is always closed.
    """
    try:
        data = bytearray()
        while len(data) <= max_bytes:
            chunk = os.read(descriptor, max_bytes + 1 - len(data))
            if not chunk:
                return data.decode("utf-8")
            data.extend(chunk)
        raise FileSizeLimitError
    finally:
        os.close(descriptor)
