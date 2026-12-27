"""Portable refusal, consumption and real owned-controller contracts; no Docker daemon."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import Mock,patch

sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'eng/pilot'))
import audit_public_cleanup_guard as guard
from native_creator_loss import Observer, check_events, check_frame, check_target

ROOT=Path(__file__).resolve().parents[2]
REFUSALS=(OSError,ValueError,guard.attempts.files.archive.ArchiveError)


def fixture():
    receipt=dict(containerId='a'*64,name='fixture',imageId='sha256:'+'b'*64,labels={'fixed':'value'},
        createStartedNs=0,createFinishedNs=2_000_000_000)
    value=dict(schema=guard.OBSERVATION,id=receipt['containerId'],name='/fixture',imageId=receipt['imageId'],
        configImage=receipt['imageId'],labels=receipt['labels'],created='1970-01-01T00:00:01Z',user='65534:65534',
        entrypoint=['python'],command=guard.COMMAND,running=True,paused=False,restarting=False,dead=False,
        networkMode='none',networks={'none':{}},readonly=True,privileged=False,capDrop=['ALL'],capAdd=None,
        securityOpt=['no-new-privileges:true'],memory=67108864,nanoCpus=250000000,pidsLimit=32,mounts=[],ports={},
        portBindings={},binds=None,tmpfs=None,volumesFrom=None,devices=None,deviceRequests=None,pidMode='',
        ipcMode='private',utsMode='',usernsMode='',restart={'Name':'no','MaximumRetryCount':0},autoRemove=True,publishAllPorts=False)
    return receipt,value


class PublicGuardContracts(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/'operator';self.root.mkdir(mode=0o700)
        self.nonce=str(uuid.uuid4())

    def claim(self,kind='cleanup'):
        return guard.attempts._claim_record(self.root,guard._ledger(kind,self.nonce),dict(status='CONSUMED',nonce=self.nonce))

    def test_exact_runtime_and_immutable_identity(self):
        receipt,value=fixture()
        self.assertEqual(guard._observation(guard.C(value),receipt),value)

    def test_every_observed_field_has_a_refusal_mutation(self):
        receipt,value=fixture()
        for key in value:
            with self.subTest(key=key):
                bad=copy.deepcopy(value);bad[key]={'18080/tcp':[]} if key in ('ports','portBindings') else (None if bad[key] is not None else ['foreign'])
                with self.assertRaises(REFUSALS):guard._observation(guard.C(bad),receipt)

    def test_unknown_observation_fields_and_duplicate_json_keys_refused(self):
        receipt,value=fixture()
        for raw in (guard.C(dict(value,extra=True)),guard.C(value)[:-1]+b',"id":"'+b'f'*64+b'"}'):
            with self.assertRaises(REFUSALS):guard._observation(raw,receipt)

    def test_limits_are_integers_and_exact(self):
        receipt,value=fixture()
        for key in ('memory','nanoCpus','pidsLimit'):
            for limit in (True,1.0,value[key]+1):
                bad=dict(value);bad[key]=limit
                with self.assertRaises(REFUSALS):guard._observation(guard.C(bad),receipt)

    def test_full_id_and_canonical_nonce_only(self):
        for bad in ('','a'*12,'A'*64,'--all',True):
            with self.assertRaises(REFUSALS):guard._identifier(bad)
        for bad in ('../x','--all','AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA'):
            with self.assertRaises(REFUSALS):guard._ledger('start',bad)

    def test_unknown_record_prefix_cannot_write(self):
        with self.assertRaises(REFUSALS):
            with guard.attempts._claim_record(self.root,'foreign-'+self.nonce+'.json',{}):self.fail('Unexpected yield')
        self.assertEqual(list(self.root.iterdir()),[])

    def test_three_independent_record_stages_are_consumed(self):
        for kind in ('start','ready','cleanup'):
            with self.claim(kind) as record:self.assertTrue(record.report()['localConsumedRecordFlushed'])
            with self.assertRaises(OSError):
                with self.claim(kind):self.fail('Replayed attempt')
        self.assertEqual(len(list(self.root.iterdir())),3)

    def test_post_claim_failure_cannot_retry(self):
        with self.assertRaises(RuntimeError):
            with self.claim():raise RuntimeError('generated failure')
        with self.assertRaises(OSError):
            with self.claim():self.fail('Retried failed action')

    def test_fsync_failure_consumes_attempt_before_yield(self):
        with patch.object(guard.attempts.os,'fsync',side_effect=OSError('generated fsync failure')):
            with self.assertRaises(OSError):
                with self.claim():self.fail('Unflushed record yielded')
        with self.assertRaises(OSError):
            with self.claim():self.fail('Reopened unflushed attempt')

    def test_fixed_arguments_have_no_mount_port_endpoint_or_payload(self):
        args=guard._arguments('fixed','sha256:'+'a'*64,{'z':'generated'})
        self.assertEqual(args[-len(guard.COMMAND):],guard.COMMAND)
        for item in ('--network=none','--read-only','--rm','--pull=never','--restart=no'):self.assertIn(item,args)
        for item in ('--mount','--volume','--publish','--privileged','--env','--host'):self.assertNotIn(item,args)

    def test_wall_and_monotonic_expiry_and_clock_rollback(self):
        owner=guard.PublicCleanupGuard.__new__(guard.PublicCleanupGuard);owner._wall=100;owner._mono=100
        for wall,mono,expected in ((100,100,0),(101,105,5),(105,101,5)):
            with patch.object(guard.time,'time_ns',return_value=wall),patch.object(guard.time,'monotonic_ns',return_value=mono):
                self.assertEqual(owner._elapsed(),expected)
        for wall,mono in ((99,100),(100,99),(100+guard.LEASE_NS+guard.ACTION_NS,100),(100,100+guard.LEASE_NS+guard.ACTION_NS)):
            with patch.object(guard.time,'time_ns',return_value=wall),patch.object(guard.time,'monotonic_ns',return_value=mono):
                with self.assertRaises(REFUSALS):owner._elapsed()

    def test_complete_source_inventory_and_cli_entrypoint_are_fixed(self):
        actual={str(p.relative_to(ROOT)).replace('\\','/') for p in (ROOT/'eng/pilot').glob('*.py')}
        self.assertEqual(set(guard.SOURCES),actual|{'eng/pilot/probe-runtime-profile.json'})
        self.assertEqual(len(guard.SOURCES),len(set(guard.SOURCES)))
        self.assertIn('eng/pilot/PublicCleanupController.py',guard.SOURCES)

    def test_wrong_source_digest_refuses_before_docker_or_controller(self):
        pins={name:guard.H((ROOT/name).read_bytes()) for name in guard.SOURCES}
        pins[guard.SOURCES[0]]='f'*64
        path=Path(sys.executable).resolve();digest=guard.H(path.read_bytes())
        with patch.object(guard.native,'_Docker') as docker,patch.object(guard,'_Controller') as controller:
            with self.assertRaises(REFUSALS):guard.PublicCleanupGuard(ROOT,self.root,self.nonce,path,digest,path,digest,pins)
            docker.assert_not_called();controller.assert_not_called()

    def generated_action(self):
        receipt,value=fixture()
        owner=guard.PublicCleanupGuard.__new__(guard.PublicCleanupGuard)
        owner._root=self.root;owner._nonce=self.nonce;owner._receipt=guard.C(receipt);owner._source_digest='c'*64
        owner._python=None;owner._ready=Mock();owner._controller=Mock()
        owner._controller.state.return_value='exited'
        owner._check=Mock();owner._elapsed=Mock(return_value=0)
        owner._docker=Mock()
        return owner,receipt,value

    def test_cleanup_flush_failure_releases_no_docker_action(self):
        owner,_,_=self.generated_action()
        with patch.object(guard.attempts.os,'fsync',side_effect=OSError('generated flush refusal')):
            with self.assertRaises(OSError):owner.cleanup()
        owner._docker._call.assert_not_called()
        with self.assertRaises(OSError):owner.cleanup()
        owner._docker._call.assert_not_called()

    def test_lost_remove_reply_is_consumed_and_cannot_delete_twice(self):
        owner,receipt,value=self.generated_action()
        owner._docker._call.side_effect=[guard.C(value),OSError('generated lost remove reply')]
        with self.assertRaises(OSError):owner.cleanup()
        self.assertEqual(owner._docker._call.call_count,2)
        self.assertEqual(owner._docker._call.call_args.args[0],['container','rm','--force',receipt['containerId']])
        with self.assertRaises(OSError):owner.cleanup()
        self.assertEqual(owner._docker._call.call_count,2)

    def test_wrong_remove_reply_cannot_claim_success_or_retry(self):
        owner,_,value=self.generated_action()
        owner._docker._call.side_effect=[guard.C(value),b'foreign\n']
        with self.assertRaises(ValueError):owner.cleanup()
        with self.assertRaises(OSError):owner.cleanup()
        self.assertEqual(owner._docker._call.call_count,2)

    def test_actual_owned_controller_identity_and_pipe_eof(self):
        path=Path(sys.executable).resolve()
        with guard.process.PinnedFile(path,guard.H(path.read_bytes()),True) as executable:
            parent=guard.identity.current_identity(executable)
            controller=guard._Controller(ROOT,executable,self.nonce,parent)
            try:
                self.assertEqual(controller.state(executable),'live')
                self.assertNotEqual(controller.observed['pid'],parent['pid'])
                controller.child.stdin.close()
                deadline=time.monotonic()+5
                while not controller.exited():
                    self.assertLess(time.monotonic(),deadline);time.sleep(0.01)
                self.assertEqual(controller.state(executable),'exited')
            finally:controller.close()

    def test_controller_rejects_wrong_actual_parent(self):
        path=Path(sys.executable).resolve()
        with guard.process.PinnedFile(path,guard.H(path.read_bytes()),True) as executable:
            parent=guard.identity.current_identity(executable);parent['birthToken']='1'
            with self.assertRaises(REFUSALS):guard._Controller(ROOT,executable,self.nonce,parent)

    def test_start_replay_refuses_before_docker_or_controller(self):
        pins={name:guard.H((ROOT/name).read_bytes()) for name in guard.SOURCES}
        path=Path(sys.executable).resolve();digest=guard.H(path.read_bytes())
        with self.claim('start'):pass
        with patch.object(guard.native,'_Docker') as docker,patch.object(guard,'_Controller') as controller:
            with self.assertRaises(OSError):guard.PublicCleanupGuard(ROOT,self.root,self.nonce,path,digest,path,digest,pins)
            docker.assert_not_called();controller.assert_not_called()


class CreatorEvents(unittest.TestCase):
    def setUp(self):
        self.nonce = "12345678-1234-4abc-8123-123456789abc"
        self.identifier = "a" * 64
        self.opened = 1_700_000_000_000_000_000
        self.killed = self.opened + 2
        self.closed = self.opened + 75_000_000_000
        self.rows = [
            dict(action=action, id=self.identifier, nonce=self.nonce,
                 name="fleetory-public-guard-" + self.nonce.replace("-", ""),
                 exit="0" if action == "die" else "", ns=self.opened + offset)
            for action, offset in zip(
                ("create", "start", "die", "destroy"), (0, 1, 29_000_000_001, 75_000_000_000)
            )
        ]
        self.raw = self.encode(self.rows)

    @staticmethod
    def encode(rows):
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def reject(self, raw, **changes):
        args = dict(nonce=self.nonce, identifier=self.identifier, opened=self.opened,
                    killed=self.killed, closed=self.closed)
        with self.subTest(raw=raw, changes=changes), self.assertRaises(ValueError):
            check_events(raw, **{**args, **changes})

    def test_capture_and_pre_dispatch(self):
        check_events(self.raw, self.nonce, self.identifier, self.opened, self.killed, self.closed)
        check_events(b"", self.nonce, None, self.opened, self.killed, self.closed)
        self.reject(self.raw, identifier=None)
        self.reject(b"")

    def test_framing_and_order(self):
        for raw in (
            self.raw[:-1], self.raw[:-3], self.raw + b"\n", self.raw + b"junk",
            self.raw.replace(b"\n", b"\r\n"), self.raw.replace(b"\n", b"\x0b"),
            b"\xff" + self.raw, b"{}\n" + self.raw, self.raw.replace(b"{", b"[", 1),
            self.raw.replace(b'"id":', b'"id":"foreign","i\\u0064":', 1),
            self.encode(self.rows[:-1]), self.encode(self.rows[::-1]),
            self.encode(self.rows[:3] + self.rows[2:]),
            self.encode(self.rows[:2] + [dict(self.rows[2], action="kill")] + self.rows[2:]),
        ):
            self.reject(raw)

    def test_fields_and_identity(self):
        for index, change in (
            (0, {"action": True}), (0, {"ns": True}), (1, {"ns": str(self.opened + 1)}),
            (2, {"exit": 0}), (2, {"exit": "1"}), (3, {"exit": "0"}),
            (0, {"extra": ""}), (1, {"name": "sentinel"}), (2, {"nonce": self.nonce.upper()}),
            (3, {"id": "b" * 64}), (1, {"action": "kill"}),
        ):
            rows = self.rows.copy()
            rows[index] = dict(rows[index], **change)
            self.reject(self.encode(rows))
        self.reject(self.encode([{k: v for k, v in row.items() if k != "exit"} for row in self.rows]))
        for identifier in ("a" * 12, "A" * 64, "g" * 64, "a" * 65):
            self.reject(self.encode([dict(row, id=identifier) for row in self.rows]), identifier=identifier)
        self.reject(self.raw, nonce=self.nonce.upper())

    def test_intervals_and_lifetime(self):
        for changes in (
            {"opened": self.opened + 1}, {"killed": self.rows[1]["ns"]},
            {"killed": self.rows[2]["ns"]}, {"closed": self.closed - 1},
            {"closed": self.closed + 1}, {"killed": float(self.killed)},
        ):
            self.reject(self.raw, **changes)
        for index, stamp in (
            (1, self.opened), (2, self.rows[2]["ns"] - 1), (3, self.rows[2]["ns"]),
        ):
            rows = self.rows.copy()
            rows[index] = dict(rows[index], ns=stamp)
            self.reject(self.encode(rows))


    def test_receipt_handoff_never_admits_identity_drift(self):
        creator = dict(pid=101, birthKind='linux-proc-start-ticks', birthToken='33', executableSha256='1'*64)
        controller = dict(creator, pid=202, birthToken='42')
        frame = dict(stage='lost-reply', nonce=self.nonce, supervisor=creator,
                     controller=controller, sourcePinsSha256='f'*64, receipt=None)
        check_frame(frame, 'lost-reply', self.nonce, creator, 'f'*64)
        for changes in (dict(stage='ready'), dict(nonce=str(uuid.uuid4())), dict(sourcePinsSha256='2'*64),
                        dict(controller=creator), dict(controller=dict(controller, pid=True)),
                        dict(supervisor=dict(creator, birthToken='35')), dict(receipt=dict(containerId=self.identifier)),
                        dict(cleanupAuthorized=True)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_frame(dict(frame, **changes), 'lost-reply', self.nonce, creator, 'f'*64)

    def test_missing_ack_can_only_observe_a_matching_live_target(self):
        frame = dict(nonce=self.nonce, sourcePinsSha256='f'*64, supervisor={'pid':1}, controller={'pid':2})
        image = 'sha256:' + 'b'*64
        reply = self.identifier.encode() + b'\n'
        client = Mock()
        observer = Observer(client, time.monotonic() + 75)
        _, target = fixture()
        labels = {'fleetory.public.guard.nonce':self.nonce, 'fleetory.public.guard.profile':guard.PURPOSE,
                  'fleetory.public.guard.source':frame['sourcePinsSha256'],
                  'fleetory.public.guard.controller':guard.H(guard.C(frame['controller'])),
                  'fleetory.public.guard.supervisor':guard.H(guard.C(frame['supervisor']))}
        target.update(name='/' + guard._name(self.nonce), labels=labels)
        client._execute.side_effect = [reply, guard.C(target)]
        value = check_target(observer, frame, 'lost-reply', image, 0)
        self.assertEqual(value['containerId'], self.identifier)
        self.assertNotIn('createReplySha256', value)
        for target_change in (dict(id='f'*64), dict(name='/other'), dict(autoRemove=False),
                              dict(labels=dict(labels, foreign='true')), dict(imageId='sha256:'+'1'*64)):
            client._execute.side_effect = [reply, guard.C(dict(target, **target_change))]
            with self.subTest(change=target_change), self.assertRaises(ValueError):
                check_target(observer, frame, 'lost-reply', image, 0)
        for raw in (b'', reply[:12]+b'\n', reply*2, reply+b'trailing'):
            client._execute.side_effect = [raw]
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                check_target(observer, frame, 'lost-reply', image, 0)
        client._execute.side_effect = [b'', reply]
        self.assertIsNone(check_target(observer, frame, 'pre-dispatch', image, 0))
        with self.assertRaises(ValueError):
            check_target(observer, frame, 'pre-dispatch', image, 0)
        for invocation in client._execute.call_args_list:
            self.assertIn(invocation.args[0][:2], (['container','ls'], ['container','inspect']))

    def test_expired_observer_cannot_dispatch(self):
        client = Mock()
        observer = Observer(client, time.monotonic() - 1)
        with self.assertRaises(ValueError):
            observer.listed(self.nonce)
        client._execute.assert_not_called()

    def test_late_or_replayed_id_does_not_bind_session(self):
        client = Mock()
        observer = Observer(client, time.monotonic() + 75)
        frame = dict(nonce=self.nonce, supervisor={}, controller={}, sourcePinsSha256='f'*64)
        reply = self.identifier.encode() + b'\n'
        client._execute.return_value = reply
        for changes in (dict(containerId=self.identifier), dict(createStartedNs=1, createFinishedNs=2),
                        dict(createStartedNs=True, createFinishedNs=2), dict(createStartedNs=4, createFinishedNs=3)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                check_target(observer, dict(frame, receipt=changes), 'before-ready', 'sha256:'+'1'*64, 0)
        self.assertTrue(all(call.args[0][:2] == ['container', 'ls'] for call in client._execute.call_args_list))


if __name__=='__main__':
    result=unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if not result.wasSuccessful() or result.skipped:raise SystemExit(1)
    print('PUBLIC GUARD CONTRACT PASS: '+json.dumps(dict(tests=result.testsRun,skipped=0,sourcePins=len(guard.SOURCES),
        actualOwnedControllerExercised=True,dockerOperationsPerformed=0,originalInputsRead=False,originalPrivatePkiUsed=False,phase7Complete=False),sort_keys=True))
