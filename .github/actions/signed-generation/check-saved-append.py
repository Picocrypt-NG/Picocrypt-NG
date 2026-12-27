"""Check an archived signed generation against a reviewed public ready release.

Print the hashes and names of missing files in upload order. Never modify the release.
"""

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

REPO = "Picocrypt-NG/Picocrypt-NG"
ACTIONS = Path(__file__).resolve().parents[1]
BUNDLE = ".sigstore.json"


def require(condition, message):
    if not condition:
        raise SystemExit(f"saved append: {message}")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON field")
    return result


def api(path):
    data = subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"])
    return json.loads(data, object_pairs_hook=unique_object)


def copy_and_hash(source, destination=None):
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    return digest.hexdigest()


def read_release(candidate):
    tag = api("git/ref/tags/" + candidate["version"])["object"]
    # Match the release gate's bound on annotated tag chains.
    for _ in range(4):
        if tag["type"] == "commit":
            break
        require(
            tag["type"] == "tag" and re.fullmatch(r"[a-fA-F0-9]{40}", tag["sha"]),
            "invalid tag object",
        )
        tag = api("git/tags/" + tag["sha"])["object"]
    require(
        tag["type"] == "commit" and tag["sha"] == candidate["source_sha"], "wrong tag"
    )
    release = api(f"releases/{candidate['release_id']}")
    require(
        release["id"] == candidate["release_id"]
        and release["tag_name"] == candidate["version"]
        and release["target_commitish"] == candidate["source_sha"]
        and release["draft"] is False
        and release["prerelease"] is False
        and release["immutable"] is False,
        "expected the approved mutable public release",
    )
    assets = release["assets"]
    require(
        len(assets)
        == len({asset["id"] for asset in assets})
        == len({asset["name"] for asset in assets}),
        "duplicate public asset",
    )
    records = {
        a["name"]: {k: a[k] for k in ("id", "name", "state", "size", "digest")}
        for a in assets
    }
    return hashlib.sha256(release["body"].encode()).hexdigest(), records


def verify_archive(args, candidate, files, work):
    owner = f"build-{args.platform}.yml"
    expected = {name: path for name, wf, path in files if wf == owner}
    require(expected, "unknown platform")
    expected.update({name + BUNDLE: path + BUNDLE for name, path in expected.items()})
    with args.archive.open("rb") as source:
        require(copy_and_hash(source) == args.archive_sha256, "archive digest mismatch")
        with zipfile.ZipFile(source) as archive:
            entries = archive.infolist()
            index = "generation-manifest.json"
            require(
                len(entries) == len(expected) + 1
                and set(archive.namelist()) == set(expected) | {index}
                and all(
                    i.filename == i.orig_filename
                    and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG)
                    and 0 < i.file_size <= 2**31
                    for i in entries
                )
                and archive.getinfo(index).file_size <= 65536,
                "unexpected signed archive contents",
            )
            manifest = json.loads(archive.read(index), object_pairs_hook=unique_object)
            records = []
            for name, path in sorted(expected.items()):
                with archive.open(name) as src, (work / name).open("xb") as dst:
                    digest = copy_and_hash(src, dst)
                records.append({"name": name, "path": path, "sha256": digest})
            require(
                manifest
                == {
                    "schema_version": 1,
                    "repository": REPO,
                    "version": candidate["version"],
                    "source_sha": candidate["source_sha"],
                    "owner_workflow": owner,
                    "canonical_manifest_sha256": candidate["manifest_sha256"],
                    "run_id": args.run_id,
                    "run_attempt": args.attempt,
                    "files": records,
                },
                "wrong generation or changed bytes",
            )
    for name, workflow, _ in files:
        if workflow == owner:
            subprocess.run(
                [
                    "bash",
                    ACTIONS / "sign-and-attest/verify-primary.sh",
                    work / name,
                    owner,
                    candidate["source_sha"],
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                env={**os.environ, "GITHUB_REPOSITORY": REPO},
            )
    return {
        f["name"]: ((work / f["name"]).stat().st_size, "sha256:" + f["sha256"])
        for f in records
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform", required=True)
    parser.add_argument("--release-id", required=True, type=int)
    parser.add_argument("--ready-digest", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--attempt", required=True)
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    require(
        args.archive.is_file() and not args.archive.is_symlink(),
        "original signed ZIP required",
    )
    require(
        args.release_id > 0
        and all(re.fullmatch(r"[1-9][0-9]*", v) for v in (args.run_id, args.attempt)),
        "invalid release, run or attempt",
    )
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    version = Path("VERSION").read_text().strip()
    manifest = subprocess.check_output(
        ["bash", ACTIONS / "stage-release/release-manifest.sh", version]
    )
    files = [line.split() for line in manifest.decode().splitlines()]
    candidate = {
        "schema": 1,
        "scope": "ready",
        "repository": REPO,
        "source_sha": source,
        "version": version,
        "release_id": args.release_id,
        "manifest_sha256": hashlib.sha256(manifest).hexdigest(),
    }
    notes, public = read_release(candidate)
    with tempfile.TemporaryDirectory() as work:
        saved = verify_archive(args, candidate, files, Path(work))
    require(public.keys() & saved.keys(), "no interrupted platform addition to resume")
    base = [public[name] for name in sorted(public.keys() - saved.keys())]
    snapshot = dict(candidate, notes_sha256=notes, assets=base)
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":")) + "\n"
    require(
        base and hashlib.sha256(canonical.encode()).hexdigest() == args.ready_digest,
        "approved base changed",
    )
    for name in public.keys() & saved.keys():
        item = public[name]
        require(
            item["state"] == "uploaded"
            and (item["size"], item["digest"]) == saved[name],
            "published bytes differ from the original generation",
        )
        require(
            name.endswith(BUNDLE) or name + BUNDLE in public,
            "primary without its signature",
        )
    require(
        read_release(candidate) == (notes, public),
        "release changed during verification",
    )
    for name in sorted(saved):
        if not name.endswith(BUNDLE):
            for file in (name + BUNDLE, name):
                if file not in public:
                    print(saved[file][1].removeprefix("sha256:") + "  " + file)


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        zipfile.BadZipFile,
        subprocess.CalledProcessError,
    ) as error:
        raise SystemExit(
            f"saved append: unable to verify the original generation ({type(error).__name__})"
        ) from None
