"""Exercise the production adapter against the primary-key size seen in Phoenix."""
from types import SimpleNamespace
from unittest.mock import Mock

from app.store import NoSqlDocTable


def test_long_compartment_ocid_round_trips_with_compact_primary_key():
    client = Mock()
    client.update_row.return_value.data.version = "v1"
    table = NoSqlDocTable(client, "deployment", "cb_compartments", ("requestable",))
    cid = "ocid1.compartment.oc1.." + "a" * 60
    doc = {"id": cid, "requestable": "true"}
    assert table.put(cid, doc) == "v1"
    row = client.update_row.call_args.args[1].value
    assert len(row["id"].encode()) < 64
    assert row["doc"] == doc
    client.get_row.return_value = SimpleNamespace(data=SimpleNamespace(value=row), headers={"etag": "v1"})
    assert table.get(cid) == (doc, "v1")
    table.delete(cid)
    assert client.get_row.call_args.kwargs["key"] == client.delete_row.call_args.kwargs["key"] == ["id:" + row["id"]]
    assert table._row_key("compartments-sync") == "compartments-sync"
    assert table._row_key(cid + "b") != row["id"]
