"""Append-only journal. A record is on disk (fsync) before its response is sent."""
import json
import os


class Journal:
    """One file of JSON lines. The first record may be a snapshot; the rest are requests."""

    def __init__(self, path):
        self.path = path
        self.fd = None

    def load(self):
        """The complete records on disk. A torn last line (a crash mid-write, never answered)
        is cut off."""
        if not os.path.exists(self.path):
            return []
        with open(self.path, "rb") as handle:
            data = handle.read()
        lines = data.split(b"\n")
        tail = lines.pop()          # empty when the file ends with a newline
        records, good = [], 0
        for index, line in enumerate(lines):
            try:
                records.append(json.loads(line))
            except ValueError:
                if index == len(lines) - 1 and not tail:
                    break           # a torn final line that happens to end in a newline
                raise
            good += len(line) + 1
        if good != len(data):
            with open(self.path, "r+b") as handle:
                handle.truncate(good)
                handle.flush()
                os.fsync(handle.fileno())
        return records

    def open(self):
        """Open for appending."""
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        self._sync_dir()

    def append(self, record):
        """Write one record and make it durable."""
        data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
        view = memoryview(data)
        while view:
            view = view[os.write(self.fd, view):]
        os.fsync(self.fd)

    def replace_with(self, record):
        """Atomically make `record` the only content of the journal."""
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            data = (json.dumps(record, separators=(",", ":")) + "\n").encode()
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        self._sync_dir()
        if self.fd is not None:
            os.close(self.fd)
        self.fd = os.open(self.path, os.O_WRONLY | os.O_APPEND, 0o600)

    def _sync_dir(self):
        try:
            fd = os.open(os.path.dirname(os.path.abspath(self.path)), os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)
