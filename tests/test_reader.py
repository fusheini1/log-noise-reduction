"""Tests for the Step 2 input reader."""

import gzip
import io
import json

from log_noise_reduction.reader import read_events


def collect(events):
    return list(events)


def test_reads_plain_text_lines(tmp_path):
    f = tmp_path / "app.log"
    f.write_text("first line\nsecond line\n", encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert len(events) == 2
    assert events[0].raw == "first line"
    assert events[1].raw == "second line"
    assert all(e.parsed for e in events)
    assert all(e.source_file == str(f) for e in events)
    assert all(e.fields == {} for e in events)


def test_reads_jsonl_lines(tmp_path):
    f = tmp_path / "events.jsonl"
    f.write_text(
        json.dumps({"level": "error", "msg": "boom"})
        + "\n"
        + json.dumps({"level": "info", "msg": "ok"})
        + "\n",
        encoding="utf-8",
    )

    events = collect(read_events([str(f)]))

    assert len(events) == 2
    assert all(e.parsed for e in events)
    assert events[0].fields["msg"] == "boom"
    assert events[1].fields["level"] == "info"


def test_reads_gzip_text_files(tmp_path):
    f = tmp_path / "app.log.gz"
    with gzip.open(f, "wt", encoding="utf-8") as handle:
        handle.write("line one\nline two\n")

    events = collect(read_events([str(f)]))

    assert [e.raw for e in events] == ["line one", "line two"]
    assert all(e.parsed for e in events)


def test_reads_gzip_jsonl_files(tmp_path):
    f = tmp_path / "events.jsonl.gz"
    with gzip.open(f, "wt", encoding="utf-8") as handle:
        handle.write(json.dumps({"msg": "one"}) + "\n" + json.dumps({"msg": "two"}) + "\n")

    events = collect(read_events([str(f)]))

    assert [e.fields["msg"] for e in events] == ["one", "two"]
    assert all(e.parsed for e in events)


def test_reads_from_stdin(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO('{"a": 1}\n{"b": 2}\n'))

    events = collect(read_events(["-"]))

    assert len(events) == 2
    assert all(e.source_file == "<stdin>" for e in events)
    assert events[0].fields == {"a": 1}
    assert events[1].fields == {"b": 2}


def test_auto_detects_jsonl_by_extension(tmp_path):
    f = tmp_path / "events.ndjson"
    f.write_text('{"x": 1}\n{"x": 2}\n', encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert all(e.parsed for e in events)
    assert [e.fields["x"] for e in events] == [1, 2]


def test_auto_detects_json_in_text_file(tmp_path):
    f = tmp_path / "mixed.log"
    f.write_text('plain line\n{"k": "v"}\n', encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert events[0].parsed
    assert events[0].fields == {}
    assert events[1].parsed
    assert events[1].fields == {"k": "v"}


def test_format_hint_text_does_not_parse_json(tmp_path):
    f = tmp_path / "data.jsonl"
    f.write_text('{"a": 1}\n', encoding="utf-8")

    events = collect(read_events([str(f)], format_hint="text"))

    assert events[0].parsed
    assert events[0].fields == {}


def test_handles_malformed_json_without_crashing(tmp_path):
    f = tmp_path / "bad.jsonl"
    f.write_text('{"good": 1}\n{not json}\n{"also": 2}\n', encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert len(events) == 3
    assert events[0].parsed
    assert not events[1].parsed
    assert any("JSON" in err for err in events[1].errors)
    assert events[2].parsed


def test_handles_empty_input(tmp_path):
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    assert collect(read_events([str(empty)])) == []

    blank = tmp_path / "blank.log"
    blank.write_text("\n\n\n", encoding="utf-8")
    assert collect(read_events([str(blank)])) == []


def test_preserves_line_numbers(tmp_path):
    f = tmp_path / "lines.log"
    f.write_text("first\n\nthird\n", encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert [e.line_number for e in events] == [1, 3]


def test_marks_invalid_lines_as_not_parsed(tmp_path):
    f = tmp_path / "bad.jsonl"
    f.write_text("{broken\n", encoding="utf-8")

    events = collect(read_events([str(f)]))

    assert len(events) == 1
    assert events[0].parsed is False
    assert events[0].errors


def test_handles_decode_errors_safely(tmp_path):
    f = tmp_path / "mixed.log"
    f.write_bytes(b"valid line\n\xff\xfe broken bytes\n")

    events = collect(read_events([str(f)]))

    assert len(events) == 2
    assert events[0].parsed
    assert events[0].errors == []
    # Undecodable bytes are replaced; the line still counts as text.
    assert events[1].parsed
    assert any("decode" in err.lower() for err in events[1].errors)
