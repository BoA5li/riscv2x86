"""Print compact per-layer evidence from a saved joint discovery run."""
import json
from pathlib import Path
import sys


def report(root):
    batch = root/'joint/discovery/batch'
    data = json.loads((batch/'batch-evaluation.json').read_text())
    for row in data['cases']:
        print(row['caseId'], row.get('programValidationLevels'), row.get('reasonCodes'))
        path = (batch/row['resultPath']).resolve(strict=True)
        if not path.is_relative_to(batch.resolve()):
            raise ValueError('foreign result path')
        result = json.loads(path.read_text())
        for attempt in result.get('attempts', []):
            for layer in (attempt.get('validation') or {}).get('layers', []):
                if layer['level'] != 'L2' or layer['status'] == 'verified':
                    continue
                detail = layer.get('detail')
                if isinstance(detail, str):
                    try:
                        detail = json.loads(detail)
                    except ValueError:
                        pass
                print('L2', layer['status'], layer.get('reasonCodes'))
                print(json.dumps(detail,ensure_ascii=False)[:1800])


if __name__ == '__main__':
    report(Path(sys.argv[1]))
