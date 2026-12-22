"""Allow ``python -m http_security_auditor``."""

from http_security_auditor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
