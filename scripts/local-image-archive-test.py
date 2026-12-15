"""Small offline fixtures for the normalized image comparison."""
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "archive_compare", Path(__file__).with_name("compare-local-image-archives.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def add_file(tar, name, payload, mode=0o644, mtime=0):
    entry = tarfile.TarInfo(name)
    entry.size, entry.mode, entry.mtime = len(payload), mode, mtime
    tar.addfile(entry, io.BytesIO(payload))


def layer(name, data, mode, mtime):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:") as tar:
        add_file(tar, name, data, mode, mtime)
    return output.getvalue()


def archive(path, mtime=0, app=b"application", user="nonroot", compose=False):
    base = layer("base", b"fixture", 0o644, 0)
    binary = layer("sentinel", app, 0o755, mtime)
    config = json.dumps({
        "os": "linux", "architecture": "amd64",
        "config": {"User": user, "Labels": {"com.docker.compose.project": "fixture"} if compose else {}},
        "rootfs": {"type": "layers", "diff_ids": [module.digest(base), module.digest(binary)]},
    }).encode()
    manifest = json.dumps([{"Config": "config.json", "Layers": ["base.tar", "app.tar"]}]).encode()
    with tarfile.open(path, "w:") as tar:
        for name, payload in (("manifest.json", manifest), ("config.json", config),
                              ("base.tar", base), ("app.tar", binary)):
            add_file(tar, name, payload)
    return module.digest(config)


class LocalImageArchiveTests(unittest.TestCase):
    def test_normalization_and_comparison_boundaries(self):
        with tempfile.TemporaryDirectory() as root:
            observed = Path(root, "observed.tar")
            rebuilt = Path(root, "rebuilt.tar")
            observed_id = archive(observed, compose=True)
            rebuilt_id = archive(rebuilt, mtime=5)
            result = module.compare(observed, observed_id, rebuilt, rebuilt_id, "sentinel")
            self.assertEqual(result["base_layers_verified"], 1)
            self.assertFalse(result["app_layer_bytes_equal"])
            self.assertFalse(result["app_file_mtime_equal"])
            for kwargs, error in (
                ({"app": b"different"}, "executable content or metadata differs"),
                ({"user": "root"}, "startup configuration differs"),
            ):
                with self.subTest(kwargs=kwargs):
                    rebuilt_id = archive(rebuilt, **kwargs)
                    with self.assertRaisesRegex(ValueError, error):
                        module.compare(observed, observed_id, rebuilt, rebuilt_id, "sentinel")
            with self.assertRaisesRegex(ValueError, "archive config does not match"):
                module.compare(observed, rebuilt_id, rebuilt, rebuilt_id, "sentinel")


if __name__ == "__main__":
    unittest.main()
