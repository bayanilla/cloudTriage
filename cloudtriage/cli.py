"""Command line: cloudtriage <provider> <command> [options]."""

import argparse
import sys

from . import VERSION, providers


def build_parser():
    p = argparse.ArgumentParser(
        prog="cloudtriage",
        description="Cloud incident-response evidence collector. Runs from the investigator's "
                    "workstation and never changes the target.")
    p.add_argument("--version", action="version", version="%(prog)s " + VERSION)
    sub = p.add_subparsers(dest="provider", metavar="provider")
    for name in providers.PROVIDERS:
        mod = providers.load(name)
        sp = sub.add_parser(name, help=mod.HELP, description=mod.HELP)
        mod.add_arguments(sp)
    return p


def main(argv=None, **kwargs):
    argv = sys.argv[1:] if argv is None else list(argv)
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.provider or not getattr(args, "command", None):
        parser.print_help()
        return 1
    return providers.load(args.provider).run(args, argv, **kwargs)
