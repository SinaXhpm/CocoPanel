"""Called as the panel UID from the disposable ext4 agent test."""

import base64
from datetime import datetime, timezone
import json
import sys
import unittest
from urllib.parse import parse_qs

import billing_live


class PackageChange(billing_live.BillingLive):
    def test_change(self):
        snapshot = {
            "Owner": "seller", "AsOf": datetime.now(timezone.utc).isoformat(),
            "Accounts": [{"User": "alice", "Owner": "seller", "Plan": "large",
                          "Disk": {"UsedBytes": 123, "LimitMiB": 16}}],
            "Plans": [{"Name": name, "Limits": limits} for name, limits in (
                ("small", {"DiskMiB": 4}), ("large", {"DiskMiB": 16}),
                ("other", {"DiskMiB": 8, "Mailboxes": 7}), ("mismatch", {"DiskMiB": 7}))]
        }
        self.cli("publish", data=json.dumps(snapshot))
        whm = "whm seller:" + self.issue("whm", "seller", "changepackage,accountsummary")
        read = "whm seller:" + self.issue("whm", "seller", "accountsummary")
        token = self.issue("directadmin", "seller", "API_MODIFY_USER,API_SHOW_USER_CONFIG")
        da = "Basic " + base64.b64encode(("seller:" + token).encode()).decode()
        with self.listener("whm", "-quota-socket", address) as w, self.listener("directadmin", "-quota-socket", address) as d:
            path = "/json-api/changepackage?api.version=1&user=alice&pkg="
            def change(plan):
                return json.loads(self.get(w, path + plan, whm)[1])["metadata"]["result"]
            def inventory():
                return parse_qs(self.get(d, "/CMD_API_SHOW_USER_CONFIG?user=alice", da)[1])["package"]
            self.assertEqual(self.get(w, path + "small", read)[0], 401)
            self.assertEqual(change("other"), 0)
            # The harness discards the agent's first acknowledgement.
            self.assertEqual(change("small"), 0)
            self.assertEqual(inventory(), ["large"])
            stale = dict(snapshot, AsOf=datetime.now(timezone.utc).isoformat())
            self.assertEqual(change("small"), 1)
            self.assertEqual(inventory(), ["small"])
            self.assertNotEqual(self.cli("publish", data=json.dumps(stale), check=False).returncode, 0)
            self.assertEqual(change("mismatch"), 0)
            self.assertEqual(inventory(), ["small"])
            result = self.get(d, "/CMD_API_MODIFY_USER?action=package&user=alice&package=large", da, method="POST")
            self.assertEqual(parse_qs(result[1])["error"], ["0"])
            self.assertEqual(inventory(), ["large"])


if __name__ == "__main__":
    billing_live.executable, address = sys.argv[1:3]
    unittest.main(argv=[sys.argv[0], "PackageChange.test_change"])
