"""CLI registration for the read-only task lineage projection."""

import argparse


def register_task_lineage_command(commands):
    lineage = commands.add_parser("lineage", help="show or rebuild non-authoritative Directory lineage")
    lineage.add_argument("task_id")
    lineage.add_argument("--rebuild", action="store_true", help="rebuild missing entries from committed dispatch claims")
    lineage.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    return lineage
