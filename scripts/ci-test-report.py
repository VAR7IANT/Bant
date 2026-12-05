"""Surface concise pytest failures as Actions annotations when log downloads are unavailable."""
import re
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()
suites = list(root.iter('testsuite'))
counts = {name: sum(int(s.get(name, 0)) for s in suites) for name in ('tests', 'failures', 'errors', 'skipped')}
print('::notice title=Pytest counts::' + ', '.join(f'{k}={v}' for k, v in counts.items()))
for case in root.iter('testcase'):
    for failure in list(case.findall('failure')) + list(case.findall('error')):
        text = failure.text or failure.get('message', '')
        # Never publish private-key material, even if a future test accidentally includes it.
        text = re.sub(r'-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----', '[private key omitted]', text, flags=re.S)
        text = text[-6000:].replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        print(f'::error title={case.get("classname")}.{case.get("name")}::{text}')
