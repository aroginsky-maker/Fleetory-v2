"""Retained native work ignores ambient Python bootstrap before input handling."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
PILOT = REPO / 'eng/pilot'


class PythonIsolationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='fleetory-python-isolation-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.marker = self.root / 'ambient-bootstrap-ran'
        (self.root / 'sitecustomize.py').write_text(
            'from pathlib import Path\nPath(' + repr(str(self.marker)) + ').write_text("injected")\n',
            encoding='utf-8')
        self.env = dict(os.environ, PYTHONPATH=str(self.root))

    def run_python(self, args, body=b'{}', home=False):
        env = dict(self.env)
        if home:
            env['PYTHONHOME'] = str(self.root / 'not-a-python-runtime')
        return subprocess.run([sys.executable, *args], input=body, capture_output=True,
                              cwd=self.root, env=env, timeout=15)

    def test_control_confirms_ambient_site_hook_is_executable(self):
        value = self.run_python(['-B', '-c', 'pass'])
        self.assertEqual(0, value.returncode)
        self.assertTrue(self.marker.is_file())

    def test_peer_preparation_refuses_metadata_without_ambient_bootstrap(self):
        value = self.run_python(['-I', '-S', '-B', str(PILOT/'historical/retained_source_bootstrap.py'), 'peer', '--prepare'], home=True)
        self.assertEqual(1, value.returncode)
        self.assertEqual(b'Retained service peer refused; no input contents logged.\n', value.stderr.replace(b'\r\n', b'\n'))
        self.assertFalse(self.marker.exists())

    def test_original_preparation_ignores_ambient_bootstrap(self):
        import hashlib
        from purpose_source_cases import launcher_source, source_files

        entry = PILOT / 'historical/original_four_source_bootstrap.py'
        pins = [hashlib.sha256(path.read_bytes()).hexdigest() for path in source_files(entry)]
        for label, args in [('direct', [str(entry)]), ('pinned', ['-c', launcher_source(), str(entry), *pins])]:
            with self.subTest(profile=label):
                value = self.run_python(['-I', '-S', '-B', *args, '--prepare'], home=True)
                self.assertEqual(1, value.returncode)
                self.assertEqual(b'', value.stdout)
                self.assertEqual(b'Original four peer refused; no input contents logged.\n',
                                 value.stderr.replace(b'\r\n', b'\n'))
                self.assertFalse(self.marker.exists())

    def test_inventory_sql_works_without_cwd_site_or_pythonhome(self):
        value = self.run_python(['-I', '-S', '-B', str(PILOT/'historical/retained_source_bootstrap.py'), 'inventory', 'sql', '--database', 'fleetory'], home=True)
        self.assertEqual(0, value.returncode)
        self.assertGreater(len(value.stdout), 100)
        self.assertEqual(b'', value.stderr)
        self.assertFalse(self.marker.exists())

    def test_both_observation_entries_remain_closed_on_invalid_input(self):
        for entry, extra in (('observation', []), ('historical-observation', ['build'])):
            with self.subTest(entry=entry):
                value = self.run_python(['-I', '-S', '-B', str(PILOT/'historical/retained_source_bootstrap.py'), entry, *extra], home=True)
                self.assertEqual(1, value.returncode)
                self.assertNotIn(b'ModuleNotFoundError', value.stderr)
                self.assertNotIn(b'Traceback', value.stderr)
                self.assertFalse(self.marker.exists())

    def assert_peer_launches(self, peer, prefix, wrapper):
        native = ' '.join((PILOT / 'PilotNativeProcess.ps1').read_text(encoding='utf-8-sig').split())
        original = 'original_four_source_bootstrap.py'
        self.assertEqual(1, peer.count('Invoke-NativeBytes'))
        self.assertIn("Invoke-NativeBytes -Executable $Preparation.path -InputBytes $Body -TimeoutSeconds 20 "
                      "-OutputLimit 262144 -ExecutableLease $Preparation.lease -RetainedPreparation $Stage "
                      "-BootstrapSha256 $bootstrapPin -RetainedRoot $directory @options", peer)
        self.assertEqual(3, peer.count('Invoke-RetainedPreparation $preparation '))
        for stage, body in (('catalog', '$codeBody'), ('prepare', '$body'), ('original-prepare', '$body')):
            self.assertEqual(1, peer.count(f"Invoke-RetainedPreparation $preparation '{stage}' {body}"))
        self.assertEqual(2, peer.count('$argv='))
        self.assertIn(f"$scriptPath=Join-Path $PSScriptRoot '{wrapper}' "
                      f"$argv={prefix},$scriptPath,'peer','--header-sha256',$HeaderSha256)", peer)
        self.assertIn(f"$scriptPath=Join-Path $PSScriptRoot '{original}' "
                      "$argv=@(Get-PilotPurposeArguments $scriptPath $pins)+@('--header-sha256',$HeaderSha256,"
                      "'--binding-sha256',$binding)", peer)
        self.assertIn("return " + prefix + ",'-c',$launcher,$ScriptFile)+$digests", native)
        self.assertIn("return @(Get-PilotPurposeArguments $scriptFile $PurposePins)+@('--prepare')", native)
        self.assertIn("$expected=Get-PilotPreparationArguments $Stage $BootstrapSha256 $PurposePins", native)
        self.assertIn("argv=$argv;original=$Preparation.original;", peer)
        self.assertIn("foreach($part in $Slot.launch.argv){$start.ArgumentList.Add($part)}", peer)
        self.assertIn("try{$Slot.pythonLease.Start($Child)}", peer)
        self.assertNotIn('[Diagnostics.Process]::Start(', peer)
        self.assertNotIn('[Environment]::CurrentDirectory=', peer)
        self.assertIn("$Arguments=Get-PilotPreparationArguments $RetainedPreparation $BootstrapSha256 $PurposePins", native)
        self.assertIn("$scriptFile=if ($Stage -ceq 'original-prepare') { Join-Path $PSScriptRoot "
                      f"'historical/{original}' }} else {{ Join-Path $PSScriptRoot 'historical/{wrapper}' }}", native)
        self.assertIn("$fixed=" + prefix + ",$scriptFile) "
                      "if ($Stage -ceq 'catalog') { return $fixed+@('catalog') } "
                      "return $fixed+@('peer','--prepare')", native)
        self.assertIn("foreach ($argument in $Arguments) { $null = $start.ArgumentList.Add($argument) }", native)

    def test_retained_launch_sites_require_isolated_no_site_prefix(self):
        def source(name):
            path = PILOT / 'historical' / ('Retained' + name + '.ps1')
            return ' '.join(path.read_text(encoding='utf-8-sig').replace('`\n', '').split())

        target = source('PostgresTarget')
        audit = source('CoupledAudit')
        server = source('ServerStage')
        peer = source('ServiceUseTransport')
        pins = (PILOT / 'HistoricalAuditInputPins.ps1').read_text(encoding='utf-8-sig')
        prefix = "@('-I','-S','-B'"
        wrapper = 'retained_source_bootstrap.py'
        self.assertIn(prefix + ",'-c',$launcher,(Join-Path $Pilot 'historical/" + wrapper + "')", pins)
        self.assertIn(prefix + ",(Join-Path $pilot 'historical/" + wrapper + "'),'historical-observation',$Mode", target)
        self.assert_peer_launches(peer, prefix, wrapper)
        self.assertIn("$vector=Get-RetainedDirectArguments $pilot $directPins $Mode $Operation", target)
        self.assertIn("Invoke-NativeBytes $comparisonPython $vector $Packet 10 -ObserveBeforeInput "
                      "-ObserveProcess {Confirm-RetainedDataTool} -DirectPython -ExecutableLease $lease", target)
        self.assertIn("Invoke-RetainedDataTool 'historical-observation' @('build') $bytes", target)
        for operation in ('sql', 'readback'):
            self.assertIn(f"Invoke-RetainedDataTool 'inventory' @('{operation}','--database',$database)", target)
        for stage in (audit, server):
            self.assertIn("Invoke-RetainedHistoricalBuild $body", stage)
            self.assertNotIn(wrapper, stage)
        self.assertIn("Invoke-RetainedDataTool 'historical-observation' @('observe') $bytes", audit)
        self.assertIn("Invoke-RetainedDataTool 'observation' -Packet $bytes", audit)
        for script, launches in ((target, 1), (audit, 0), (server, 0)):
            self.assertEqual(launches, script.count('Invoke-NativeBytes'))
        for script in (peer, target, audit, server):
            self.assertNotIn("@('-B',", script)
            self.assertNotIn('Start-Process', script)


if __name__ == '__main__':
    unittest.main()
