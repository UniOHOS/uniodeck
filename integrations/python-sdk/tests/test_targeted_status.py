"""Single-target status with a synthetic HTTP transport."""
import io
import unittest
from unittest.mock import Mock

from uniodeck import UnioDeckClient


class TargetedStatus(unittest.TestCase):
    def test_missing_caller_sends_nothing(self):
        client = UnioDeckClient("http://127.0.0.1:1")
        client._opener.open = Mock(side_effect=AssertionError("unexpected request"))
        for call in (client.device_status, client.takeover_status):
            with self.assertRaises(ValueError):
                call("d")
        client._opener.open.assert_not_called()

    def test_snapshot_cannot_claim_freshness(self):
        client = UnioDeckClient("http://127.0.0.1:1", caller_session_id="scope:id")
        client._opener.open = Mock(return_value=io.BytesIO(
            b'{"device_id":"phone:1","substate":"HMOS_ONLINE","lease_state":"STANDALONE_IDLE","live_read":true}'))
        self.assertIs(client.device_status("phone:1")["live_read"], False)
        request = client._opener.open.call_args.args[0]
        self.assertEqual(request.selector, "/api/v1/devices/phone%3A1/status")
        self.assertEqual(request.get_header("X-uniodeck-caller"), "scope:id")

    def test_invalid_snapshot_states(self):
        import json
        client = UnioDeckClient("http://127.0.0.1:1", caller_session_id="scope:id")
        for call, payload in (
            (client.device_status, {"substate": "HMOS_ONLINE"}),
            (client.device_status, {"substate": "bad", "lease_state": "AI_ACTIVE"}),
            (client.takeover_status, {"gate_state": "AI_ACTIVE", "external_lease": {}}),
            (client.takeover_status, {"gate_state": "AI_ACTIVE", "external_lease": {"state": "bogus"}}),
        ):
            data = json.dumps(dict(payload, device_id="d")).encode()
            client._opener.open = Mock(return_value=io.BytesIO(data))
            with self.assertRaises(ValueError):
                call("d")
