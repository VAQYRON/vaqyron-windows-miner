from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == ["hybrid"]:
        from .hybrid_launcher import main as hybrid_main

        return hybrid_main(arguments[1:])
    from .windows_launcher import main as legacy_main

    return legacy_main(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
