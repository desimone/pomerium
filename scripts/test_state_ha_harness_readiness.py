import json
import unittest

import state_ha_harness as H


class TestReadinessDiagnostics(unittest.TestCase):
    def test_plain_revocation_unavailable_503(self):
        d = H.summarize_readiness_probe(503, "revocation state unavailable\n", None)
        self.assertEqual(d["kind"], "revocation_unavailable")
        self.assertEqual(d["http_status"], 503)
        self.assertIsNone(d["transport_error"])
        self.assertEqual(d["unready_components"], [])
        self.assertEqual(d["body_excerpt"], "revocation state unavailable")

    def test_404_probe_not_registered(self):
        d = H.summarize_readiness_probe(404, "", None)
        self.assertEqual(d["kind"], "probe_not_registered")
        self.assertEqual(d["http_status"], 404)
        self.assertIsNone(d["transport_error"])
        self.assertEqual(d["unready_components"], [])

    def test_transport_error(self):
        err = H._format_transport_err(ConnectionRefusedError(61, "Connection refused"))
        d = H.summarize_readiness_probe(None, "", err)
        self.assertEqual(d["kind"], "transport_error")
        self.assertIsNone(d["http_status"])
        self.assertEqual(d["transport_error"], "ConnectionRefusedError(errno=61): Connection refused")
        self.assertEqual(d["unready_components"], [])

    def test_excerpt_capped_at_300_bytes(self):
        payload = json.dumps({f"component.{i:02d}": {"status": "STARTING"} for i in range(40)})
        d = H.summarize_readiness_probe(503, payload, None)
        self.assertEqual(d["kind"], "components_unready")
        self.assertEqual(len(d["unready_components"]), 40)
        self.assertLessEqual(len(d["body_excerpt"].encode()), 300)

    def test_json_components_redacts_raw_errors_and_attributes(self):
        secret_err = "Bearer SUPER_SECRET_TOKEN_VALUE failed connecting to dsn://secret"
        secret_attr = "PRIVATE_ATTR_SECRET_123"
        payload = json.dumps({
            "xds.cluster": {"status": "RUNNING"},
            "xds.envoy": {"status": "STARTING", "attributes": [{"Key": "k", "Value": secret_attr}]},
            "storage.backend": {"status": "RUNNING", "error": secret_err, "attributes": [{"Key": "a", "Value": secret_attr}]},
            "databroker.sync": {"status": "UNAVAILABLE", "error": secret_err},
        })
        d = H.summarize_readiness_probe(503, payload, None)
        self.assertEqual(d["kind"], "components_unready")
        self.assertEqual(d["http_status"], 503)
        self.assertIsNone(d["transport_error"])
        self.assertEqual(d["unready_components"], ["databroker.sync", "storage.backend", "xds.envoy"])
        rendered = repr(d)
        self.assertNotIn(secret_err, rendered)
        self.assertNotIn(secret_attr, rendered)
        self.assertIn("storage.backend:RUNNING+err", d["body_excerpt"])
        self.assertIn("xds.envoy:STARTING", d["body_excerpt"])
        self.assertIn("databroker.sync:UNAVAILABLE+err", d["body_excerpt"])

    def test_non_json_body_does_not_echo_raw_text(self):
        d = H.summarize_readiness_probe(500, "raw internal secret stacktrace", None)
        self.assertEqual(d["kind"], "non_json_response")
        self.assertEqual(d["http_status"], 500)
        self.assertNotIn("secret", d["body_excerpt"])


if __name__ == "__main__":
    unittest.main()
