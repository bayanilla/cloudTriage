"""CloudTriage: cloud incident-response evidence collector.

A shared core (evidence folder, hashing, manifest, reports, LLM brief,
redaction) plus one module per cloud provider under cloudtriage.providers.
AWS is implemented; Azure and GCP are planned and plug in the same way.
"""

VERSION = "0.1.0"
