"""loadCounters on the BuildMetadata node: a write replaces its own keys only."""

from etl.build_metadata import write_load_counters

_NODES = "MATCH (b:BuildMetadata) RETURN b.loadCounters AS loadCounters"


def _create(writer, **props):
    result = writer.execute_one("CREATE (b:BuildMetadata) SET b = $props", {"props": props})
    assert result["success"], result["errors"]


def test_a_write_replaces_its_own_keys_only(scratch_writer):
    _create(scratch_writer, loadCounters=[
        "CAR.detected_by_dropped=9", "KEV.dropped_no_vulnerability=1"])

    result = write_load_counters(scratch_writer, {"CAR.detected_by_dropped": 2})

    assert result["success"], result["errors"]
    assert result["stats"] == {"loadCounters": 1}
    (node,) = scratch_writer.read_rows(_NODES)
    assert sorted(node["loadCounters"]) == [
        "CAR.detected_by_dropped=2", "KEV.dropped_no_vulnerability=1"]


def test_the_first_write_creates_the_list(scratch_writer):
    _create(scratch_writer, specVersion="1.3.0")

    write_load_counters(scratch_writer, {"KEV.dropped_no_vulnerability": 0})

    assert scratch_writer.read_rows(_NODES) == [
        {"loadCounters": ["KEV.dropped_no_vulnerability=0"]}]


def test_without_a_build_metadata_node_none_is_created(scratch_writer):
    result = write_load_counters(scratch_writer, {"CAR.detected_by_dropped": 2})

    assert result["success"], result["errors"]
    assert result["stats"] == {"loadCounters": 0}
    assert scratch_writer.read_rows(_NODES) == []
