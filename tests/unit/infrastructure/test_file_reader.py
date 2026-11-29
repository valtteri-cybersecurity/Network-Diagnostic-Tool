import os
from unittest.mock import Mock

import pytest

from network_diagnostic.diagnostics.dns import collector as dns_collector
from network_diagnostic.infrastructure import file_reader


@pytest.fixture(autouse=True)
def resolved_is_running(monkeypatch):
    """By default systemd-resolved is running; tests of the other case patch it again."""
    monkeypatch.setattr(dns_collector, "is_systemd_resolved_running", Mock(return_value=True))


def test_read_and_close_returns_text_and_closes_the_descriptor():
    read_end, write_end = os.pipe()
    os.write(write_end, "päivää".encode("utf-8"))
    os.close(write_end)

    assert file_reader.read_and_close(read_end, 100) == "päivää"

    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_accepts_exactly_max_bytes_and_rejects_one_more():
    read_end, write_end = os.pipe()
    os.write(write_end, b"12345")
    os.close(write_end)
    assert file_reader.read_and_close(read_end, 5) == "12345"

    read_end, write_end = os.pipe()
    os.write(write_end, b"123456")
    os.close(write_end)
    with pytest.raises(file_reader.FileSizeLimitError):
        file_reader.read_and_close(read_end, 5)
    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_closes_the_descriptor_after_a_decode_error():
    read_end, write_end = os.pipe()
    os.write(write_end, b"\xff")
    os.close(write_end)

    with pytest.raises(UnicodeDecodeError):
        file_reader.read_and_close(read_end, 10)

    with pytest.raises(OSError):
        os.fstat(read_end)


def test_read_and_close_of_empty_input_is_an_empty_text():
    read_end, write_end = os.pipe()
    os.close(write_end)

    assert file_reader.read_and_close(read_end, 10) == ""


def test_read_and_close_collects_several_chunks(monkeypatch):
    chunks = [b"ab", b"cd", b""]
    closed = []

    class FakeOs:
        """Only the names that _read_and_close uses; the real os module stays untouched."""

        @staticmethod
        def read(descriptor, count):
            return chunks.pop(0)

        @staticmethod
        def close(descriptor):
            closed.append(descriptor)

    monkeypatch.setattr(file_reader, "os", FakeOs)

    assert file_reader.read_and_close(77, 10) == "abcd"
    assert closed == [77]
