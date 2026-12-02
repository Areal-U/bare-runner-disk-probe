"""Return the worker's already-admitted 2.0.10 context to the local artifact client."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import normal

normal.b.require(normal.R209, 'The personal uploader requires the 2.0.10 generation')
normal.b.env_int('R28_COLLECTION_CLAIM')
print(json.dumps(normal.context(), separators=(',', ':')))
