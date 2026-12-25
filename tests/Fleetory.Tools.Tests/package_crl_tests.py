"""Exercise inert extension values under one generated package hold. No real PKI."""
import json
from pathlib import Path
import shutil
import subprocess
import unittest

from package_hold_tests import GeneratedPackageCase, generated_hold, inventory


def generated_addresses():
    worker = Path(__file__).with_name("GeneratedCrl.Tests.ps1")
    pwsh = shutil.which("pwsh")
    if not pwsh:
        raise RuntimeError("PowerShell required")
    process = subprocess.run(
        [pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(worker)],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False,
    )
    if process.returncode or process.stderr:
        raise RuntimeError("Generated DER checks failed")
    output = inventory.strict_json(process.stdout, 16384)
    if set(output) != {"counts", "sets"} or output["counts"] != [73, 6, 40, 32]:
        raise ValueError("Unexpected DER checks")
    return output["sets"]


class GeneratedCrlTests(GeneratedPackageCase):
    def test_offline_extensions_under_original_hold(self):
        expected, ready, window = self.fixture.seal()
        pins = inventory._records(expected, ready, window)
        with generated_hold.hold(self.root, pins, self.started_ns, created=self.created) as archives:
            def evaluate():
                packet = json.dumps(self.fixture.observations).encode()
                return inventory._evaluate(expected, pins, archives, packet, self.started_ns)

            cases = generated_addresses()
            self.assertEqual(len(cases), 28)
            self.assertEqual(len({tuple(row) for row in cases}), 28)
            self.assertEqual([len(row) for row in cases[:6]], [1, 2, 1, 1, 1, 8])
            self.assertEqual(len(cases[3][0]), 512)
            self.assertEqual(len(cases[4][0].split("/")[3:]), 16)
            # A distinct final timestamp rules out a conflicting fingerprint as the refusal reason.
            last = self.fixture.observations[self.fixture.last]["certificates"][1]
            last["sha256"] = "D" * 64
            for addresses in cases[:6]:
                for item in self.fixture.observations.values():
                    for certificate in item["certificates"]:
                        certificate["crl"] = addresses
                result = evaluate()
                self.assertIs(result["generatedOnly"], True)
                for key in ("executionAuthorized", "verifiedPackageSignatures", "revocationChecked"):
                    self.assertIs(result[key], False)
                self.assertEqual(set(result["packages"]), set(self.fixture.observations))
                for name, package in result["packages"].items():
                    self.assertEqual(package["blockSha256"], self.fixture.observations[name]["blockSha256"])
                    self.assertEqual([c["role"] for c in package["certificates"]], ["repository", "timestamp"])
                    for certificate in package["certificates"]:
                        self.assertEqual(certificate["crl"], addresses)

            first = self.fixture.certificate
            for addresses in cases[6:]:
                self.assertEqual(len(addresses), 2)
                self.assertIn("https://crl.example.org/ok.crl", addresses)
                for certificate, count in ((first, 0), (last, 34)):
                    previous = certificate["crl"]
                    certificate["crl"] = addresses
                    self.assertEqual(evaluate(), {"error": "metadata", "processed": count})
                    certificate["crl"] = previous


if __name__ == "__main__":
    suite = unittest.main(exit=False)
    if not suite.result.wasSuccessful() or suite.result.testsRun != 1 or suite.result.skipped:
        raise SystemExit(1)
    print("GENERATED DER PASS 73 point checks, 46 extension checks, 32 placements, "
          "6 accepted sets, 22 first and 22 last refusals, 35 generated packages")
