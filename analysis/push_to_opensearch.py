#!/usr/bin/env python3
"""
Bulk-index a Cowrie log into OpenSearch / the Wazuh indexer.

Credentials come from the environment, never from the command line:

    OPENSEARCH_USER, OPENSEARCH_PASSWORD

Each document ID is a hash of the event, so running the script twice does not
create duplicates.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from itertools import islice
from typing import Any, Iterable, Iterator

import httpx

from parse_logs import add_input_argument, read_cowrie_logs, run_cli

MAPPING = {
    "mappings": {
        "properties": {
            "timestamp": {"type": "date"},
            "eventid": {"type": "keyword"},
            "src_ip": {"type": "ip", "ignore_malformed": True},
            "session": {"type": "keyword"},
        }
    }
}


def batches(events: Iterable[dict[str, Any]], size: int) -> Iterator[list[dict[str, Any]]]:
    """Split a stream into lists of at most ``size`` events."""
    iterator = iter(events)
    while batch := list(islice(iterator, size)):
        yield batch


def bulk_body(events: Iterable[dict[str, Any]]) -> str:
    """Build the newline-delimited body for the ``_bulk`` API."""
    lines = []
    for event in events:
        doc = json.dumps(event, sort_keys=True)
        doc_id = hashlib.sha256(doc.encode()).hexdigest()
        lines += [json.dumps({"index": {"_id": doc_id}}), doc]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Index a Cowrie log into OpenSearch.")
    add_input_argument(parser)
    parser.add_argument("--url", default="https://localhost:9200")
    parser.add_argument("--index", default="cowrie-honeypot")
    parser.add_argument("--batch-size", type=int, default=5000)
    parser.add_argument("--insecure", action="store_true",
                        help="Accept the self-signed lab certificate")
    args = parser.parse_args()

    user, password = os.environ.get("OPENSEARCH_USER"), os.environ.get("OPENSEARCH_PASSWORD")
    if not user or not password:
        print("Error: set OPENSEARCH_USER and OPENSEARCH_PASSWORD", file=sys.stderr)
        return 1

    sent = failed = 0
    try:
        with httpx.Client(base_url=args.url, auth=(user, password),
                          verify=not args.insecure, timeout=60) as client:
            if client.head(f"/{args.index}").status_code == 404:
                client.put(f"/{args.index}", json=MAPPING).raise_for_status()
            for batch in batches(read_cowrie_logs(args.input), args.batch_size):
                response = client.post(f"/{args.index}/_bulk", content=bulk_body(batch),
                                       headers={"Content-Type": "application/x-ndjson"})
                response.raise_for_status()
                result = response.json()
                if result.get("errors"):
                    failed += sum("error" in item["index"] for item in result["items"])
                sent += len(batch)
                print(f"\rSent {sent:,} events", end="", flush=True)
    except httpx.HTTPError as exc:
        print(f"\nError: {exc}", file=sys.stderr)
        return 1

    print(f"\nDone: {sent - failed:,} indexed, {failed:,} rejected")
    return 1 if failed else 0


if __name__ == "__main__":
    run_cli(main)
