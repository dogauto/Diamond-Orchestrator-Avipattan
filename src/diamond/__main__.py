import sys
import os

# Ensure src directory is on sys.path when running as a module
project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

if sys.version_info < (3, 11):
    print("diamond requires Python >=3.11", file=sys.stderr)
    raise SystemExit(2)

from .cli import main

raise SystemExit(main())

# Support for: python -m diamond shell
if len(sys.argv) > 1 and sys.argv[1] == "shell":
    from .shell import main as _shell_main
    raise SystemExit(_shell_main())
