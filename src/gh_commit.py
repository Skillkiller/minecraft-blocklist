"""Create a GitHub-signed (Verified) commit for new archive/ files via `gh api graphql`."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

MUTATION = (
    "mutation($input: CreateCommitOnBranchInput!) { "
    "createCommitOnBranch(input: $input) { commit { oid url } } }"
)


def main() -> int:
    changed_paths = sorted(
        subprocess.check_output(
            ["git", "ls-files", "--others", "--exclude-standard", "archive/"],
            text=True,
        ).splitlines()
    )
    if not changed_paths:
        print("No new archive files to commit.")
        return 0

    check_jsons = [p for p in changed_paths if p.endswith(".json") and "/checks/" in p]
    if len(check_jsons) == 1:
        headline = f"chore(archive): capture {Path(check_jsons[0]).stem}"
    elif len(check_jsons) > 1:
        headline = (
            f"chore(archive): capture {len(check_jsons)} checks "
            f"({Path(check_jsons[0]).stem} .. {Path(check_jsons[-1]).stem})"
        )
    else:
        headline = "chore(archive): capture check"

    payload = {
        "query": MUTATION,
        "variables": {
            "input": {
                "branch": {
                    "repositoryNameWithOwner": os.environ["GITHUB_REPOSITORY"],
                    "branchName": os.environ.get("GITHUB_REF_NAME", "master"),
                },
                "expectedHeadOid": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                "message": {"headline": headline},
                "fileChanges": {
                    "additions": [
                        {
                            "path": path,
                            "contents": base64.b64encode(Path(path).read_bytes()).decode("ascii"),
                        }
                        for path in changed_paths
                    ]
                },
            }
        },
    }

    proc = subprocess.run(
        ["gh", "api", "graphql", "--input", "-"],
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.stdout:
        print(proc.stdout.strip())
    if proc.returncode != 0:
        print(proc.stderr.strip(), file=sys.stderr)
        return proc.returncode
    return 0


if __name__ == "__main__":
    sys.exit(main())
