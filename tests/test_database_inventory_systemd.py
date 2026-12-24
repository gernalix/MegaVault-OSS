import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
UNIT_DIR = ROOT / "tools" / "systemd"


class DatabaseInventorySystemdTests(unittest.TestCase):
    def test_timer_uses_only_the_bounded_reconciler(self):
        service = (UNIT_DIR / "megavault-database-inventory.service").read_text(encoding="utf-8")
        timer = (UNIT_DIR / "megavault-database-inventory.timer").read_text(encoding="utf-8")
        self.assertIn(
            "ExecStart=/usr/bin/python3 %h/MegaVault/megavault.py database-inventory-reconcile",
            service,
        )
        self.assertNotIn("--check-integrity", service)
        self.assertIn("TimeoutStartSec=90", service)
        self.assertIn("SuccessExitStatus=75", service)
        self.assertIn("Unit=megavault-database-inventory.service", timer)
        self.assertIn("OnCalendar=*:0/15", timer)
        self.assertNotIn("OnActiveSec=", timer)
        self.assertNotIn("OnBootSec=", timer)
        self.assertNotIn("OnStartupSec=", timer)
        self.assertNotIn("OnUnitActiveSec=", timer)
        self.assertIn("Persistent=true", timer)


if __name__ == "__main__":
    unittest.main()
