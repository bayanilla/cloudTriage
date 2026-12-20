"""Cloud providers. Each provider module exposes:

  NAME          short name used on the command line ("aws")
  HELP          one-line description
  add_arguments(subparsers)   adds the provider's subcommands
  run(args, argv) -> int      runs the chosen subcommand, returns the exit code

and writes evidence only through cloudtriage.core, so every provider produces
the same folder layout, Manifest.json, Summary.html, LLM-Brief.md and archive.
"""

import importlib

# name -> module path. Azure and GCP are planned and will be added here.
PROVIDERS = {"aws": "cloudtriage.providers.aws"}


def load(name):
    return importlib.import_module(PROVIDERS[name])
