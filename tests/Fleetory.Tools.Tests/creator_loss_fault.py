"""Inject one interruption into the fixed, generated guardian in this child only."""
from pathlib import Path
import runpy
import sys
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'eng/pilot'))
import audit_public_cleanup_guard as guard

require = guard.packet.require
FAULTS = ('pre-dispatch', 'lost-reply', 'before-ready')


def pause(owner, stage, receipt=None):
    require(owner._receipt is False and owner._controller.state(owner._python) == 'live')
    frame = dict(nonce=owner._nonce, stage=stage, supervisor=owner._parent,
                 controller=owner._controller.observed, sourcePinsSha256=owner._source_digest,
                 receipt=receipt)
    print(guard.C(frame).decode('ascii'), flush=True)
    time.sleep(20)
    raise TimeoutError('Creator interruption missed')


def interrupt(owner, stage, create):
    """Keep the real Docker invocation and the original consumer in the same process."""
    call = owner._docker._call
    dispatched = withheld = False

    def inject(args):
        nonlocal dispatched, withheld
        if args[0] != 'run':
            return call(args)
        require(not dispatched)
        if stage == 'pre-dispatch':
            pause(owner, stage)
        dispatched = True
        reply = call(args)
        if stage == 'lost-reply':
            # Consume a successful response at the test boundary. Never send its ID.
            require(reply == guard._identifier(reply[:64].decode('ascii')).encode('ascii') + b'\n')
            withheld = True
            return b''
        return reply

    def before_commit(root, name, record):
        require(dispatched and stage == 'before-ready' and root == owner._root)
        require(name == guard._ledger('ready', owner._nonce))
        pause(owner, stage, record)

    with patch.object(owner._docker, '_call', inject), patch.object(guard.attempts, '_claim_record', before_commit):
        try:
            create(owner)
        except guard.packet.PairError:
            require(withheld and stage == 'lost-reply' and owner._receipt is False)
        else:
            raise AssertionError('Interrupted create returned normally')
    # Even a later valid Docker result cannot revive the consumed attempt.
    with patch.object(owner._docker, '_call', side_effect=AssertionError('Unexpected retry')) as native:
        for action in (lambda: create(owner), owner.cleanup):
            try:
                action()
            except guard.packet.PairError:
                continue
            raise AssertionError('Lost reply admitted')
        native.assert_not_called()
    pause(owner, stage)


def run():
    require(len(sys.argv) == 3 and sys.argv[2] in FAULTS)
    stage = sys.argv.pop()
    create = guard.PublicCleanupGuard.create
    entrypoint = runpy.run_path(str(ROOT / 'eng/pilot/Run-PublicCleanupGuard.py'))['run']

    def fault(owner):
        interrupt(owner, stage, create)

    with patch.object(guard.PublicCleanupGuard, 'create', fault):
        entrypoint()


if __name__ == '__main__':
    run()
