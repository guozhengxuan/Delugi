"""Default private result location for a new local benchmark run."""
import os
from pathlib import Path
import uuid


def new_run_path(prefix):
    state = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    root = Path(os.environ.get('DELUGI_RESULTS_DIR') or state / 'delugi/results').expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root / f'{prefix}-{uuid.uuid4().hex}'
