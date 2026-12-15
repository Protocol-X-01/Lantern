"""Compare locally saved MIRAGE image layers without unpacking or running them."""
import gzip
import hashlib
import io
import json
import sys
import tarfile

COMPOSE_LABELS = {"com.docker.compose.project", "com.docker.compose.service", "com.docker.compose.version"}
TIME_HEADERS = {"mtime", "atime", "ctime"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def read_member(archive, name, maximum=32 * 1024 * 1024):
    member = archive.getmember(name)
    require(member.isfile() and member.size <= maximum, f"unexpected archive member type or size: {name}")
    return archive.extractfile(member).read()


def validate_archive(path, image_id):
    with tarfile.open(path, "r:") as archive:
        manifests = json.loads(read_member(archive, "manifest.json"))
        require(len(manifests) == 1, "expected a single-image Docker archive")
        manifest = manifests[0]
        config_bytes = read_member(archive, manifest["Config"])
        require(digest(config_bytes) == image_id, "archive config does not match the expected image ID")
        data = json.loads(config_bytes)
        layer_ids = data["rootfs"]["diff_ids"]
        layer_names = manifest["Layers"]
        require(data["rootfs"]["type"] == "layers" and len(layer_names) == len(layer_ids) and len(layer_ids) > 1,
                "archive layer inventory is inconsistent")
        for name, expected in zip(layer_names, layer_ids):
            final_layer = read_member(archive, name)
            if final_layer.startswith(b"\x1f\x8b"):
                with gzip.GzipFile(fileobj=io.BytesIO(final_layer)) as layer:
                    final_layer = layer.read(32 * 1024 * 1024 + 1)
                require(len(final_layer) <= 32 * 1024 * 1024, "inflated layer exceeds the local proof limit")
            require(digest(final_layer) == expected, "layer bytes do not match the image diff ID")
    return data, final_layer


def app_file(layer, binary):
    with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as archive:
        members = archive.getmembers()
        require(len(members) == 1, "expected only the application executable in the final layer")
        member = members[0]
        require(member.name == binary and member.isfile(), "final layer did not contain the expected executable")
        headers = {key: value for key, value in member.pax_headers.items() if key not in TIME_HEADERS}
        return (member.mode, member.uid, member.gid, member.uname, member.gname, headers,
                digest(archive.extractfile(member).read())), member.mtime


def startup_config(data):
    config = dict(data["config"])
    labels = config.get("Labels") or {}
    config["Labels"] = {key: value for key, value in labels.items() if key not in COMPOSE_LABELS}
    return config


def compare(observed_path, observed_id, rebuilt_path, rebuilt_id, binary):
    observed, observed_layer = validate_archive(observed_path, observed_id)
    rebuilt, rebuilt_layer = validate_archive(rebuilt_path, rebuilt_id)
    observed_platform = tuple(observed.get(field) for field in ("os", "architecture", "variant"))
    rebuilt_platform = tuple(rebuilt.get(field) for field in ("os", "architecture", "variant"))
    require(observed_platform == rebuilt_platform, "image platforms differ")
    require(startup_config(observed) == startup_config(rebuilt), "startup configuration differs")
    observed_layers = observed["rootfs"]["diff_ids"]
    rebuilt_layers = rebuilt["rootfs"]["diff_ids"]
    require(observed_layers[:-1] == rebuilt_layers[:-1], "ordered base layer diff IDs differ")
    observed_file, observed_mtime = app_file(observed_layer, binary)
    rebuilt_file, rebuilt_mtime = app_file(rebuilt_layer, binary)
    require(observed_file == rebuilt_file, "application layer executable content or metadata differs")
    return {
        "observed_config_id": observed_id,
        "rebuilt_config_id": rebuilt_id,
        "base_layers_verified": len(observed_layers) - 1,
        "startup_config_matches_excluding_compose_labels": True,
        "app_file_sha256": observed_file[-1],
        "app_file_metadata_matches_excluding_times": True,
        "app_file_mtime_equal": observed_mtime == rebuilt_mtime,
        "app_layer_bytes_equal": observed_layers[-1] == rebuilt_layers[-1],
    }


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("usage: compare-local-image-archives.py <observed tar> <observed id> <rebuilt tar> <rebuilt id> <binary>")
    try:
        print(json.dumps(compare(*sys.argv[1:]), sort_keys=True))
    except (ValueError, KeyError, OSError, tarfile.TarError) as error:
        sys.exit(f"Image comparison failed: {error}")
