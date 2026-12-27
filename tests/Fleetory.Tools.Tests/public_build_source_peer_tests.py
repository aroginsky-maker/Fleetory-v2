from dataclasses import replace
from pathlib import Path
import base64
import copy
import hashlib
import io
import json
import os
import queue
import shutil
import subprocess
import sys
import tarfile
import threading
import unittest
import uuid

repo=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo/'eng/pilot'))
sys.path.insert(0,str(Path(__file__).parent))
from public_build import intake, output
import audit_backend_binding_tests as backend
import audit_probe_image_tests as images
import audit_retained_cleanup_guard as guardian
import audit_publication_namespace as namespace
import public_build_intake_tests as input_models
from public_build import peer
from public_build import publication_bootstrap as loader


def source_frame():
    entries = {}
    for name in sorted(loader.SOURCE_MODULES):
        path = repo/'eng/pilot'/('/'.join(name.split('.'))+'.py')
        data = path.read_bytes()
        entries[name] = dict(source=base64.b64encode(data).decode('ascii'), sha256=hashlib.sha256(data).hexdigest())
    return dict(schema='fleetory.source-code-frame.v1', modules=entries)


def generated_context_pin(recipe, files):
    stream = io.BytesIO()
    contents = {'Dockerfile': recipe.encode('ascii')}
    contents.update(('publish/' + name, files[name]) for name in sorted(files))
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for name, data in contents.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            archive.addfile(item, io.BytesIO(data))
    return hashlib.sha256(stream.getvalue()).hexdigest()


class PeerTests(unittest.TestCase):
    def setUp(self):
        self.fixture=input_models.IntakeTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.root=Path(self.fixture.temp.name)
        self.prepare_descriptor()

    def prepare_descriptor(self):
        body={'checkout':vars(self.fixture.checkout),'sources':self.fixture.sp,'packages':self.fixture.pp,'crls':copy.deepcopy(self.fixture.cp)}
        for pin in body['crls'].values():
            for key in ('thisUpdate','nextUpdate'):pin[key]=pin[key].isoformat()
        (self.root/'peer-fixture.json').write_text(json.dumps(body),encoding='utf-8')
        self.expected=self.fixture.capture().take()

    def powershell(self, marker, pinned=False, driver='PublicBuildSourceTransaction.Tests.ps1',
                   delivery=None, inventory_case=None):
        # Both pins come from the parent before the isolated child opens its files.
        python=Path(sys.executable).resolve(strict=True)
        pwsh=shutil.which('pwsh')
        self.assertIsNotNone(pwsh)
        env=os.environ.copy()
        env['PATH']=str(python.parent)+os.pathsep+env['PATH']
        entry=Path(__file__).with_name(driver)
        args=[pwsh,'-NoProfile','-NonInteractive','-File',str(entry),
            '-FixtureRoot',str(self.root.resolve(strict=True)),
            '-PythonSha256',hashlib.sha256(python.read_bytes()).hexdigest(),
            '-SelectionSha256',self.fixture.selection,
            '-ContextSha256',hashlib.sha256(self.expected).hexdigest()]
        if pinned:
            frame=json.dumps(source_frame(),separators=(',',':')).encode()
            (self.root/'source-code.json').write_bytes(frame)
            (self.root/'fresh_server_pair.py').write_bytes(b'raise SystemExit(99)')
            env['PYTHONPATH']=str(self.root)
            script=Path(loader.__file__).read_bytes()
            args.extend(['-PythonPath',str(python),'-BootstrapSha256',hashlib.sha256(script).hexdigest(),
                         '-CodeSha256',hashlib.sha256(frame).hexdigest()])
        if inventory_case is not None:
            self.assertTrue(pinned)
            self.assertIsNone(delivery)
            args.extend(['-InventoryCase', inventory_case])
        body = None
        if delivery is not None:
            body = json.dumps(delivery, separators=(',', ':')).encode()
            self.assertLessEqual(len(body), 16777216)
            publisher = base64.b64decode(delivery['codeFrame'], validate=True)
            pin = hashlib.sha256(publisher).hexdigest()
            modules = loader.admitted_modules(publisher, pin)
            for name, content in modules.items():
                self.assertEqual((repo/'eng/pilot'/(name.replace('.', '/')+'.py')).read_bytes(), content)
            for name, entry in json.loads(frame)['modules'].items():
                self.assertEqual(entry['sha256'], hashlib.sha256(modules[name]).hexdigest())
            args.extend(['-DeliverySha256', hashlib.sha256(body).hexdigest(), '-PublicationSha256', pin])
        proc=subprocess.run(args, input=body, stdin=subprocess.DEVNULL if body is None else None,
            capture_output=True,env=env,timeout=45,check=False)
        self.assertEqual(0,proc.returncode,proc.stderr[:2048].decode('utf-8','replace'))
        self.assertEqual([marker],proc.stdout.splitlines())
        self.assertEqual(b'',proc.stderr)
        print(marker.decode('ascii'), flush=True)

    def test_parent_pins_drive_the_actual_dotnet_source_transaction(self):
        self.powershell(b'PASS 7 generated Python to .NET source transactions')

    def test_pinned_launch_and_original_process_survive_through_transaction(self):
        self.powershell(b'PASS 4 pinned source transactions and 14 launch controls', pinned=True)

    def stage_reviewed_packages(self):
        from package_inventory_tests import InventoryFixture
        from package_review import inventory

        model = InventoryFixture()
        pins, readiness, window = model.seal()
        review = inventory.review(pins, readiness, window, model.archives, json.dumps(model.observations).encode())
        self.assertIs(review['generatedOnly'], True)
        for flag in ('executionAuthorized', 'verifiedPackageSignatures', 'revocationChecked'):
            self.assertIs(review[flag], False)

        # Only the sealed input supplies paths. The review is evidence, never a launch grant.
        packages = json.loads(readiness)['packages']
        self.assertEqual(35, len(packages))
        self.assertEqual(packages.keys(), review['packages'].keys())
        fixture = self.fixture
        checkout = input_models.tested_checkout(fixture.sp, pins.revision)
        fixture.checkout = replace(checkout, tree=pins.tree)
        fixture.pp = packages
        fixture.selection = intake.describe_selection(
            fixture.checkout, fixture.sp, packages, fixture.cp)['selectionSha256']
        expected = {}
        for name, metadata in packages.items():
            path = metadata['path']
            data = model.archives[path]
            self.assertEqual(metadata['bytes'], len(data))
            self.assertEqual(metadata['sha256'], hashlib.sha256(data).hexdigest())
            self.assertEqual(metadata['sha256'], review['packages'][name]['sha256'])
            target = fixture.roots[1] / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            expected['packages/' + name] = data
        return expected

    def test_pinned_inventory_refuses_same_size_substitution_after_review(self):
        expected = self.stage_reviewed_packages()
        self.prepare_descriptor()
        # The original unselected p.1.nupkg must not appear in the flat context.
        with tarfile.open(fileobj=io.BytesIO(self.expected), mode='r:') as bundle:
            members = [m for m in bundle if m.name.startswith('packages/')]
            self.assertCountEqual(expected, [m.name for m in members])
            for member in members:
                self.assertTrue(member.isfile())
                self.assertEqual(expected[member.name], bundle.extractfile(member).read())
        self.powershell(b'PASS pinned inventory intact exit 0', pinned=True, inventory_case='intact')

        # Swap in another valid envelope without resealing the plan or updating either pin.
        donor, victim = sorted(self.fixture.pp)[-2:]
        replacement = expected['packages/' + donor]
        original = expected['packages/' + victim]
        self.assertEqual(len(original), len(replacement))
        self.assertNotEqual(original, replacement)
        (self.fixture.roots[1] / self.fixture.pp[victim]['path']).write_bytes(replacement)
        self.powershell(b'PASS pinned inventory replaced exit 37', pinned=True, inventory_case='replaced')

    def test_pinned_source_sdk_lease_handoff(self):
        self.powershell(b'PASS 16 pinned source to SDK transactions with generated replies',
                        pinned=True, driver='PinnedSourceSdk.Tests.ps1')

    def generated_delivery(self):
        fixture = Path(__file__).with_name('sdk_publication_fixture.py')
        generated = subprocess.run([sys.executable, '-I', '-S', '-B', str(fixture)],
                                   stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True)
        self.assertEqual(b'', generated.stderr)
        payload = json.loads(generated.stdout)
        archive = base64.b64decode(payload['archive'], validate=True)
        expected = output.inspect(archive, hashlib.sha256(archive).hexdigest())
        self.assertEqual(4, len(expected))
        manifest = namespace.bundle.manifest_from_files(expected)
        value = json.loads(manifest)
        receipt = namespace.bundle.prep.canonical(dict(verified=True, files=len(expected),
            bytes=sum(map(len, expected.values())), bundleSha256=value['sha256']))
        payload.update(manifestPin=hashlib.sha256(manifest).hexdigest(), receiptPin=hashlib.sha256(receipt).hexdigest())
        return payload, expected

    def test_pinned_sdk_publication_and_readback(self):
        payload, expected = self.generated_delivery()
        recipe = 'FROM separately-approved-generated-fixture\n'
        payload.update(recipe=recipe, contextPin=generated_context_pin(recipe, expected))
        cases = ('publish', 'other-output', 'other-scope', 'owner-copy', 'substitute-controller',
                 'missing-readback', 'corrupt-copy', 'publication-loss')
        self.drive_delivery(payload, expected, cases, 'publication and readback')

    def drive_delivery(self, payload, expected, cases, label):
        payload['nonces'] = {case: uuid.uuid4().hex for case in cases}
        if label in ('target commands', 'target schema', 'target schema-cleanup', 'target postgres',
                     'target interruptions'):
            self.command_fixture(payload)
        roots = {}
        for case, nonce in payload['nonces'].items():
            root = self.root.resolve(strict=True)/('fleetory-sdk-publication-' + nonce)
            root.mkdir()
            (root/'controls').mkdir()
            (root/'repository/artifacts').mkdir(parents=True)
            roots[case] = root, root.stat()
        if label == 'target postgres':
            self.assertEqual(('postgres-sql-mismatch',), cases)
            self.powershell(b'PASS 1 pinned SDK target postgres transactions',
                            pinned=True, driver='PinnedSourceSdk.Tests.ps1', delivery=payload)
        elif label == 'target interruptions':
            self.assertEqual(('lost-in-state', 'lost-in-copy'), cases)
            self.assertEqual(cases, tuple(payload['nonces']))
            self.assertNotIn('part', payload['target'])
            self.powershell(b'PASS 2 pinned SDK target interruptions transactions',
                            pinned=True, driver='PinnedSourceSdk.Tests.ps1', delivery=payload)
        elif 'target' in payload:
            # Each child has the same ordered plan and its own 45-second limit.
            self.assertEqual((8, 8), (len(cases), len(roots)))
            parts = 4 if label in ('target schema', 'target schema-cleanup') else 2
            size = len(cases) // parts
            for index in range(1, parts + 1):
                part = f'{index}/{parts}'
                payload['target']['part'] = part
                self.powershell(f'PASS {size} pinned SDK {label} part {part} transactions'.encode('ascii'),
                                pinned=True, driver='PinnedSourceSdk.Tests.ps1', delivery=payload)
        else:
            self.powershell(f'PASS {len(cases)} pinned SDK {label} transactions'.encode('ascii'),
                            pinned=True, driver='PinnedSourceSdk.Tests.ps1', delivery=payload)
        for case, (root, original) in roots.items():
            with self.subTest(case=case):
                self.assertTrue(os.path.samestat(original, root.stat()))
                artifacts = root/'repository/artifacts'
                if case == 'other-scope':
                    self.assertEqual([], list(artifacts.iterdir()))
                else:
                    nonce = str(uuid.UUID(hex=payload['nonces'][case]))
                    self.check_retained(artifacts, nonce, expected)
                    if 'target' in payload:
                        self.check_target(root, nonce, case, expected, payload['manifestPin'])

    def command_fixture(self, payload):
        # A regular inert file exercises the original executable lease. The
        # PowerShell fixture substitutes only the native process boundary.
        docker = self.root/('docker.exe' if os.name == 'nt' else 'docker')
        docker.write_bytes(b'generated non-executable client')
        payload['clientPin'] = hashlib.sha256(docker.read_bytes()).hexdigest()
        image = images.BUILT
        identifier = payload['target']['stopped']['id']
        fixed = {
            'probe-build': ['build', '--quiet', '--network=none', '--pull=false', '--no-cache',
                            '--force-rm', '--file', 'Dockerfile', '-'],
            'probe-state': ['image', 'inspect', '--format', guardian.IMAGE_FORMAT, image],
            'copy-state': ['container', 'inspect', '--format', guardian.STOP_FORMAT, identifier],
            'copy-bytes': ['cp', identifier + ':/tool/.', '-'],
            'copy-rm': ['container', 'rm', identifier],
            'copy-gone': ['container', 'inspect', identifier],
            'probe-rm': ['image', 'rm', '--no-prune', image],
            'probe-gone': ['image', 'inspect', image],
        }
        payload['baseReplies'] = {}
        for index, base in enumerate(images.BASE_VALUES):
            name = f'base-{index}'
            observed = base.copy()
            fixed[name] = ['image', 'inspect', '--format', guardian.BASE_FORMAT, observed.pop('reference')]
            payload['baseReplies'][name] = backend.binding.canonical(observed).decode()
        payload['commands'] = fixed
        payload['creates'] = {case: guardian._copy_arguments(dict(nonce=str(uuid.UUID(hex=nonce)), imageId=image))
                              for case, nonce in payload['nonces'].items()}

        if payload['target']['group'] in ('schema', 'schema-cleanup', 'postgres'):
            self.schema_fixture(payload, image)

    def schema_fixture(self, payload, image):
        identifier = 'd'*64
        tmpfs = 'rw,noexec,nosuid,nodev,size=67108864,uid=3322,gid=3322,mode=0700'
        command = ['/tool/ServerBackendProbe.dll', 'restore-schema']
        payload['commands'].update({
            'schema-create': ['create', '--name', '', '--network=none', '--read-only', '--user=3322:3322',
                              '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--memory=256m',
                              '--cpus=1', '--pids-limit=64', '--restart=no', '--tmpfs', '/tmp:' + tmpfs,
                              '--entrypoint=dotnet', image, *command],
            'schema-state': ['inspect', identifier],
            'schema-start': ['start', '--attach', identifier],
            'schema-rm': ['rm', '--force', identifier],
        })
        payload['schema'] = dict(
            Id=identifier, Image=image, Mounts=[], State=dict(Status='created', Running=False, Pid=0),
            NetworkSettings=dict(Ports={}, Networks={'none': {}}),
            Config=dict(Image=image, User='3322:3322', Entrypoint=['dotnet'], Cmd=command),
            HostConfig=dict(NetworkMode='none', ReadonlyRootfs=True, Privileged=False, AutoRemove=False,
                            PublishAllPorts=False, PortBindings={}, Links=None, VolumesFrom=None,
                            Memory=268435456, NanoCpus=1000000000, PidsLimit=64, CapDrop=['ALL'], CapAdd=None,
                            PidMode='', IpcMode='private', UTSMode='', Binds=None, Devices=[], DeviceRequests=None,
                            SecurityOpt=['no-new-privileges:true'], RestartPolicy=dict(Name='no'),
                            Tmpfs={'/tmp': tmpfs}))

    def target_group(self, group, cases):
        payload, expected = self.generated_delivery()
        del payload['readback']  # The stopped copy must come from the returned context.
        profile = (repo/'eng/pilot/probe-runtime-profile.json').read_bytes()
        self.assertEqual(images.policy.PROFILE_SHA256, hashlib.sha256(profile).hexdigest())
        runtime = json.loads(profile)
        plan = json.loads(payload['planTemplate'])
        plan['probeSha256'] = hashlib.sha256(expected['ServerBackendProbe.dll']).hexdigest()
        payload['planTemplate'] = namespace.bundle.prep.canonical(plan).decode()
        bases = images.BASE_VALUES
        image = images.observed(dict(openedNs=0, labels={}, bases=bases))
        stopped = backend.sample(dict(openedNs=0, name='generated', imageId=image['id'], labels={}), 'e'*64)
        stopped.update(schema=images.policy.STOP_SCHEMA, configImage=image['id'], user='3322:3322', entrypoint=['/bin/true'],
                       command=None, running=False, status='created', pid=0, autoRemove=False,
                       environment=runtime['environment'], ulimits=runtime['ulimits'])
        payload['target'] = dict(group=group, image=image, stopped=stopped, probePin=plan['probeSha256'],
            bases=base64.b64encode(backend.binding.canonical(bases)).decode(), profile=base64.b64encode(profile).decode())
        self.drive_delivery(payload, expected, cases, 'target ' + group)

    def check_target(self, root, nonce, case, files, manifest_pin):
        control = root/'controls'/namespace.control.namespace_name(nonce)
        intent_file = control/'image-intent.json'
        if case in ('bad-profile', 'wrong-base', 'base-error', 'base-duplicate'):
            self.assertFalse(intent_file.exists())
            return
        intent = json.loads(intent_file.read_bytes())['intent']
        self.assertEqual(nonce, intent['nonce'])
        self.assertEqual(hashlib.sha256((control/'reservation.json').read_bytes()).hexdigest(), intent['controlSha256'])
        self.assertEqual(manifest_pin, intent['bundleManifestSha256'])
        self.assertEqual(images.BASE_VALUES, intent['bases'])
        recipe = images.policy.definition(intent)
        self.assertEqual(hashlib.sha256(recipe).hexdigest(), intent['definitionSha256'])
        self.assertEqual(generated_context_pin(recipe.decode('ascii'), files), intent['contextSha256'])
        bound = control/'image-binding.json'
        if case in ('unknown-build', 'foreign-image', 'foreign-client', 'different-context', 'build-stderr',
                    'image-stderr', 'image-label', 'image-layers', 'image-time', 'base-reused'):
            self.assertFalse(bound.exists())
        else:
            self.assertEqual(images.BUILT, json.loads(bound.read_bytes())['imageId'])

    def test_target_build_custody(self):
        self.target_group('build', ('target-ok', 'bad-profile', 'wrong-base', 'unknown-build', 'foreign-image',
                                    'foreign-client', 'different-context', 'build-stderr'))

    def test_target_image_binding(self):
        self.target_group('image', ('image-label', 'image-layers', 'image-time', 'image-stderr',
                                    'unknown-create', 'create-stderr', 'foreign-store', 'copy-controller-loss'))

    def test_target_stopped_copy_profile(self):
        self.target_group('stopped', ('running', 'mounted', 'copy-time', 'copy-environment',
                                      'wrong-image', 'copy-limit', 'copy-privileged', 'copy-missing'))

    def test_target_readback_and_release(self):
        self.target_group('readback', ('copy-stderr', 'copy-empty', 'wrong-bytes', 'loss-verified',
                                      'false-absence', 'raw-bypass', 'early-release', 'bad-image-absence'))

    def test_target_schema_binding(self):
        self.target_group('schema', ('schema-ok', 'schema-no-take', 'schema-ack', 'schema-loss',
                                     'schema-short', 'schema-reused', 'schema-profile', 'schema-output'))

    def test_target_schema_cleanup(self):
        self.target_group('schema-cleanup', ('schema-skip', 'schema-throw', 'schema-two', 'schema-disposed',
                                            'schema-reused-copy', 'schema-diagnostic', 'schema-start-loss', 'schema-absence'))

    def test_target_generated_postgres(self):
        self.target_group('postgres', ('postgres-sql-mismatch',))

    def test_target_command_interruptions(self):
        self.target_group('interruptions', ('lost-in-state', 'lost-in-copy'))

    def test_target_command_binding(self):
        self.target_group('commands', ('commands-ok', 'base-error', 'base-duplicate', 'base-reused',
                                       'commands-reused-copy', 'commands-loss', 'commands-absence', 'commands-ack'))

    def check_retained(self, artifacts, nonce, expected):
        # Only the outer TemporaryDirectory owns teardown, including on peer refusal.
        held = artifacts/namespace.name(nonce)
        self.assertEqual([held], list(artifacts.iterdir()))
        self.assertEqual({namespace.MARKER, namespace.OUTPUT}, {path.name for path in held.iterdir()})
        marker = json.loads((held/namespace.MARKER).read_bytes())
        self.assertEqual(nonce, marker['nonce'])
        self.assertGreater(marker['ownerPid'], 0)
        emitted = held/namespace.OUTPUT
        self.assertEqual(set(expected), {path.name for path in emitted.iterdir()})
        for name, data in expected.items():
            path = emitted/name
            self.assertEqual(path, path.resolve(strict=True))
            self.assertEqual(1, path.stat().st_nlink)
            self.assertEqual(data, path.read_bytes())

    def test_closed_source_module_set_refuses_even_rehashed_invalid_frames(self):
        frame = source_frame()
        self.assertEqual(14, len(frame['modules']))
        def check(value):
            raw = json.dumps(value).encode()
            return loader.source_modules(raw, hashlib.sha256(raw).hexdigest())
        self.assertEqual(loader.SOURCE_MODULES, check(frame).keys())
        for mode in ('publication', 'missing', 'shadow', 'module-drift', 'entry'):
            with self.subTest(mode=mode):
                changed = copy.deepcopy(frame)
                entries = changed['modules']
                if mode == 'publication':
                    changed['schema'] = 'fleetory.publication-code-frame.v1'
                elif mode == 'missing':
                    del entries['recovery_files']
                elif mode == 'shadow':
                    entries['os'] = entries['audit_archive']
                elif mode == 'module-drift':
                    entries['public_build.peer']['source'] = base64.b64encode(b'pass').decode('ascii')
                else:
                    changed['entry'] = 'public_build.publication_peer'
                with self.assertRaises(ValueError):
                    check(changed)

    def start(self,mode='normal'):
        process=subprocess.Popen([sys.executable,'-I','-S','-B',str(Path(__file__).with_name('PublicBuildSourceFixture.py')),str(self.root.resolve(strict=True)),mode,self.fixture.selection],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        self.addCleanup(self.close,process)
        return process

    @staticmethod
    def close(process):
        if process.poll() is None:process.kill()
        process.communicate(timeout=5)

    def check(self,raw):
        self.assertGreaterEqual(len(raw),peer.HEADER.size)
        magic,length,digest,nonce=peer.HEADER.unpack(raw[:peer.HEADER.size])
        self.assertEqual(peer.MAGIC,magic);self.assertEqual(len(self.expected),length)
        self.assertEqual(hashlib.sha256(self.expected).digest(),digest);self.assertNotEqual(b'\0'*16,nonce)
        end=peer.HEADER.size+length
        self.assertEqual(self.expected,raw[peer.HEADER.size:end])
        return raw[end:]

    def test_rewritten_local_sources_and_fixture_snapshot_cannot_replace_parent_selection(self):
        path=self.root/'peer-fixture.json'
        body=json.loads(path.read_bytes())
        changed=b'// unreviewed replacement'
        (self.root/'source/src/Example.cs').write_bytes(changed)
        body['sources']['src/Example.cs']=input_models.pin(changed)
        body['checkout']=vars(input_models.tested_checkout(body['sources']))
        path.write_text(json.dumps(body),encoding='utf-8')
        child=self.start()
        raw,error=child.communicate(input=peer.REQUEST,timeout=10)
        self.assertEqual(37,child.returncode)
        self.assertEqual(b'',raw)
        self.assertEqual(b'Public input fixture refused; no contents logged.\n',error)

    def test_actual_child_transfers_exact_frame_and_closes_without_sdk_permit(self):
        p=self.start();raw,error=p.communicate(input=b'',timeout=10)
        self.assertEqual(0,p.returncode,error.decode('utf-8','replace')[:2048]);self.assertEqual(b'',error);self.assertEqual(b'',self.check(raw))

    def test_parent_canonicalizes_owned_root_before_child_scope_check(self):
        self.root=self.root/'source'/'..'
        p=self.start();raw,error=p.communicate(input=b'',timeout=10)
        self.assertEqual(0,p.returncode,error.decode('utf-8','replace')[:2048])
        self.assertEqual(b'',error);self.assertEqual(b'',self.check(raw))

    def test_one_request_emits_one_permit_from_live_capsule(self):
        p=self.start();raw,error=p.communicate(input=peer.REQUEST,timeout=10)
        self.assertEqual(0,p.returncode,error.decode('utf-8','replace')[:2048]);self.assertEqual(b'',error);self.assertEqual(peer.PERMIT,self.check(raw))

    def test_unknown_or_replayed_control_is_refused(self):
        for message in (b'X',b'SS',b'SX'):
            with self.subTest(message=repr(message)):
                p=self.start();raw,error=p.communicate(input=message,timeout=10)
                self.assertEqual(37,p.returncode,error.decode('utf-8','replace')[:2048])
                self.assertIn(self.check(raw),(b'',peer.PERMIT))
                self.assertEqual(b'Public input fixture refused; no contents logged.\n',error)

    def test_shortened_fixture_original_expiry_exits_with_parent_pipe_still_open(self):
        p=self.start('expiry')
        received=queue.Queue(maxsize=1)
        def drain():
            try:
                header=p.stdout.read(peer.HEADER.size)
                if len(header)!=peer.HEADER.size:raise ValueError('Short test header')
                length=peer.HEADER.unpack(header)[1]
                if not 0<length<131072:raise ValueError('Test body bound')
                body=p.stdout.read(length)
                if len(body)!=length:raise ValueError('Short test body')
                received.put((header,body))
            except Exception as error:received.put(error)
        reader=threading.Thread(target=drain,daemon=True);reader.start()
        try:result=received.get(timeout=5)
        except queue.Empty:
            p.kill();p.wait(timeout=5);reader.join(2)
            self.fail('Bounded fixture frame read timed out')
        reader.join(2);self.assertFalse(reader.is_alive())
        if isinstance(result,Exception):raise result
        header,body=result
        self.assertEqual(b'',self.check(header+body))
        self.assertEqual(37,p.wait(timeout=5));self.assertFalse(p.stdin.closed)
        self.assertEqual(b'',p.stdout.read())

    def test_broken_output_consumes_capture_before_any_control_read(self):
        value=self.fixture.capture();read,write=os.pipe();commands,command_write=os.pipe()
        os.close(read)
        try:
            with self.assertRaises(OSError):peer.serve_capture(value,commands,write)
            self.assertTrue(value.report()['taken'])
            with self.assertRaises(ValueError):value.take()
        finally:
            for descriptor in (write,commands,command_write):os.close(descriptor)


if __name__=='__main__':unittest.main()
