"""Generated-only source child for protocol tests; no SDK/Docker or original reader."""
from pathlib import Path
import datetime as dt
import json
import os
import sys

repo=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo/'eng/pilot'))
from public_build import intake
from public_build.peer import serve_capture

assert len(sys.argv)==4 and sys.argv[2] in ('normal','expiry','must-permit','must-withhold')
root=Path(sys.argv[1]).absolute()
assert root.name.startswith('fleetory-public-intake-model-') and root.resolve()==root
metadata=(root/'peer-fixture.json').read_bytes();assert len(metadata)<=65536
value=json.loads(metadata);assert value.keys()=={'sources','packages','crls','checkout'}
crls=value['crls']
for pin in crls.values():
    for name in ('thisUpdate','nextUpdate'):pin[name]=dt.datetime.fromisoformat(pin[name])
if sys.argv[2]=='expiry':intake.LIFETIME=1  # Shortened generated-only fixture, not a product option.
try:
    captured=intake.capture(tuple(root/n for n in ('source','packages','crls')),value['sources'],value['packages'],crls,
                            checkout=intake.TestedCheckout(**value['checkout']),expected_selection_sha256=sys.argv[3])
    serve_capture(captured,0,1)
    if sys.argv[2] in ('must-permit','must-withhold'):
        expected=sys.argv[2]=='must-permit'
        report=captured.report()
        if report['sdkAttempted']!=expected or report['sdkAdmitted']!=expected:
            raise ValueError('Unexpected generated permit state')
except Exception:
    os.write(2,b'Public input fixture refused; no contents logged.\n')
    raise SystemExit(37)
