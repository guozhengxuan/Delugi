#!/usr/bin/env python3
"""Build the actual Delugi, Raptr, Simple-IT, Autobahn, Mysticeti and Moonshot nodes together."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import sys
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
LOCK = Path("core/build/Cargo.lock")
RUST = "1.92.0"
RAPTR_PIN = "a4c98047cf8aeae3571168d02fb7e343140d2948"
RAPTR_ARCHIVE_SHA = "a3da363be4fe6e93eef27c81e5ba30cc8182e73cd468ea72792d5215ad437932"
NATIVE = {"simpleit-mempool": "mempool", "simpleit-dispersed": "dispersed",
          "autobahn": "normal", "autobahn-blips": "blips"}
RAPTR_MEMBERS = ("core/raptr/node", "core/raptr/native", "core/raptr/qs", "core/raptr/transport",
                 "shared/crypto-aptos", "shared/network-async", "shared/runtime-async", "shared/store-rocksdb")
PRODUCTS = {"delugi": ("delugi-node", "delugi-replica"), "raptr-shared-node": ("raptr-shared-node",),
            "simpleit-runtime": ("simpleit-node",), "autobahn-counterpart": ("autobahn-node",),
            "delugi-mysticeti": ("mysticeti-node", "mysticeti-c-native", "mysticeti-replay"),
            "delugi-moonshot": ("moonshot-node", "moonshot-replay")}
# Upstream was qualified in release mode; its initial slot lookups use unsigned wraparound.
DEV_PACKAGE_PROFILES = {"autobahn-primary": {"overflow-checks": False},
                        "autobahn-blips-primary": {"overflow-checks": False}}
for family in NATIVE:
    PRODUCTS[family + "-native"] = ((family + "-native", family + "-verifier")
                                     if family.startswith("autobahn") else (family + "-native",))


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tree(path):
    return {p.relative_to(path).as_posix(): sha(p) for p in sorted(path.rglob("*")) if p.is_file()}


def write_json(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temp, path)


@contextmanager
def build_lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def checked_git_environment():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="file")
    return env


def source_repository(supplied, work, name, url, commit, online):
    if supplied:
        repository = supplied.expanduser().resolve(strict=True)
    else:
        base = work / "sources"
        base.mkdir(exist_ok=True)
        repository = base / (name + ".git")
        if not repository.exists() and online:
            with tempfile.TemporaryDirectory(dir=base) as temp:
                fresh = Path(temp) / "repository"
                subprocess.run(["git", "init", "--bare", "--quiet", fresh], check=True)
                fetch_env = checked_git_environment()
                fetch_env.update(GIT_ALLOW_PROTOCOL="https", GIT_TERMINAL_PROMPT="0")
                subprocess.run(["git", "-C", fresh, "fetch", "--no-tags", "--depth=1", url, commit],
                               env=fetch_env, check=True)
                fresh.rename(repository)
    if not repository.is_dir():
        raise ValueError(f"Missing pinned {name} repository. Pass its local path or use --online once.")
    subprocess.run(["git", "-C", repository, "cat-file", "-e", commit + "^{commit}"],
                   env=checked_git_environment(), check=True)
    return repository


def toolchain_name(requested):
    if requested:
        return requested
    installed = subprocess.check_output(["rustup", "toolchain", "list"], text=True)
    if any(line.startswith("stable-") for line in installed.splitlines()):
        stable = subprocess.check_output(["rustc", "+stable", "--version"], text=True).split()
        if len(stable) > 1 and stable[1] == RUST:
            return "stable"
    return RUST


def aptos_sources(checkout, work):
    """Verify the canonical Git archive and reuse its content at one stable path."""
    source = work / "upstream" / RAPTR_PIN
    source.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryFile(dir=work) as data:
        subprocess.run(["git", "-C", checkout, "archive", "--format=tar", RAPTR_PIN], check=True,
                       stdout=data, env=checked_git_environment())
        data.seek(0)
        if hashlib.file_digest(data, "sha256").hexdigest() != RAPTR_ARCHIVE_SHA:
            raise ValueError("Raptr Git archive differs from the pinned author source")
        data.seek(0)
        with tarfile.open(fileobj=data) as archive:
            if not source.exists():
                with tempfile.TemporaryDirectory(dir=source.parent) as tmp:
                    extracted = Path(tmp) / "tree"
                    extracted.mkdir()
                    archive.extractall(extracted, filter="data")
                    extracted.rename(source)
            entries = set()
            for member in archive:
                path = source / member.name
                if member.isfile():
                    expected = hashlib.file_digest(archive.extractfile(member), "sha256").hexdigest()
                    if path.is_symlink() or sha(path) != expected:
                        raise ValueError(f"changed Raptr build input: {member.name}")
                elif member.issym():
                    if not path.is_symlink() or os.path.normpath(os.readlink(path)) != os.path.normpath(member.linkname):
                        raise ValueError(f"changed Raptr source symlink: {member.name}")
                elif not member.isdir() or path.is_symlink() or not path.is_dir():
                    raise ValueError(f"unexpected Raptr source entry: {member.name}")
                entries.add(path.relative_to(source).as_posix())
            actual = {p.relative_to(source).as_posix() for p in source.rglob("*")}
            if actual != entries:
                raise ValueError("Raptr source tree contains unrecorded or missing files")
    return source


def inputs(root=None):
    """Inventory source trees and materializer inputs, excluding local generated state."""
    root = ROOT if root is None else Path(root).resolve(strict=True)
    files = {Path("Cargo.toml"), LOCK, Path("scripts/build_unified_native.py")}
    excluded = {".git", ".native-deps", ".cargo", "__pycache__", "target", "build-evidence"}
    embedded = re.compile(r'include_(?:bytes|str)!\(\s*"([^"]+)"\s*\)')
    for parent in ("src", "node", "shared", "core", "examples", "tests"):
        for base, children, entries in os.walk(root / parent):
            children[:] = [c for c in children if c not in excluded]
            for name in entries:
                path = Path(base) / name
                if name != "Cargo.toml" and path.suffix != ".rs":
                    continue
                files.add(path.relative_to(root))
                if path.suffix == ".rs":
                    for ref in embedded.findall(path.read_text()):
                        files.add((path.parent / ref).resolve().relative_to(root))
    simpleit = Path("core/simple-it")
    files.update(simpleit / "threshold" / name for name in ("sources.json", "mempool.patch"))
    for index in ("dispersed/sources.json", "mempool-sources.json", "evidence/sources.json"):
        files.add(simpleit / index)
    for helper in ("dispersed/materialize.py", "evidence/materialize.py"):
        files.add(simpleit / helper)
    for index in ("dispersed/sources.json", "mempool-sources.json"):
        item = json.loads((root / simpleit / index).read_bytes())
        files.update(Path(item[k]) for k in ("evaluation_patch", "dependency_lock"))
        if index == "mempool-sources.json":
            files.update(simpleit / "mempool" / name for name in item["tree_files_sha256"])
    witnesses = json.loads((root / simpleit / "evidence/sources.json").read_bytes())["profiles"]
    files.update(simpleit / "evidence" / v["patch"] for v in witnesses.values())
    ab = Path("core/autobahn")
    files.add(ab / "PROFILES.json")
    for profile, info in json.loads((root / ab / "PROFILES.json").read_bytes())["profiles"].items():
        files.update(ab / "profiles" / profile / name for name in info["base_files_before_port_overlays"])
    for path in files:
        actual = (root / path).resolve(strict=True)
        if not actual.is_relative_to(root) or (root / path).is_symlink():
            raise ValueError(f"repository input escapes checkout: {path}")
    return {p.as_posix(): sha(root / p) for p in sorted(files)}


def strip_workspace(text):
    """Only the generated root defines a workspace, overrides and build profiles."""
    return re.sub(r"^\[(?:workspace|patch|profile)(?:\.[^\]]+)?\][ \t]*\n.*?(?=^\[|\Z)", "",
                  text, flags=re.S | re.M)


def toml_value(value):
    if isinstance(value, dict):
        return "{ " + ", ".join(k + " = " + toml_value(v) for k, v in value.items()) + " }"
    return json.dumps(value, ensure_ascii=False)


def raptr_paths(text, base, upstream):
    pattern = r'(path\s*=\s*")[^"]*?\.native-deps/' + RAPTR_PIN + '/([^"]+)(")'
    return re.sub(pattern, lambda m: m[1] + os.path.relpath(upstream / m[2], base) + m[3], text)


def namespace_variant(profile, native):
    """Rename Cargo IDs and executables, preserving upstream Rust import names."""
    info = tomllib.loads((native / "Cargo.toml").read_text())["workspace"]
    members = info["members"]
    names = {name: profile + "-" + ("native" if name == "node" else name) for name in members}
    for name in members:
        crate = native / name
        path = crate / "Cargo.toml"
        text = path.read_text()
        text, changes = re.subn(r'(?m)^name\s*=\s*"' + re.escape(name) + '"', 'name = "' + names[name] + '"', text, count=1)
        if changes != 1:
            raise ValueError(f"unrecognized upstream package name: {path}")
        pattern = r'(?m)^([\w-]+)\s*=\s*\{\s*path\s*=\s*"\.\./([\w-]+)"'
        text = re.sub(pattern, lambda m: f'{m[1]} = {{ package = "{names[m[2]]}", path = "../{m[2]}"', text)
        text = text.replace('rocksdb = "0.16.0"', 'rocksdb = { workspace = true }')
        text = text.replace('rocksdb = "0.22.0"', 'rocksdb = { workspace = true }')
        if name == "node":
            for old, new in (("benchmark_client", profile + "-benchmark-client"),
                             ("autobahn-verify", profile + "-verifier")):
                text = re.sub(r'(?m)^name\s*=\s*"' + old + '"', 'name = "' + new + '"', text)
        if (crate / "src/lib.rs").is_file() and "[lib]" not in text:
            text += '\n[lib]\nname = "' + name + '"\n'
        path.write_text(text)
    (native / "Cargo.toml").unlink()
    return [native / name for name in members]


def simpleit_threshold(package, native):
    """Apply the opt-in vote backend only to the unified witnessed source."""
    overlay = package / "threshold"
    index = json.loads((overlay / "sources.json").read_bytes())
    patch = overlay / "mempool.patch"
    module = overlay / "auth.rs"
    if sha(patch) != index["patch_sha256"] or sha(module) != index["module_sha256"]:
        raise ValueError("Simple-IT threshold overlay does not match its inventory")
    for stage in ("inputs", "outputs"):
        if stage == "outputs":
            env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
            env["GIT_CEILING_DIRECTORIES"] = str(native.parent)
            subprocess.run(["git", "apply", "--no-index", "--whitespace=nowarn", "-"],
                           cwd=native, input=patch.read_bytes(), check=True, env=env)
        for name, expected in index[stage + "_sha256"].items():
            if sha(native / name) != expected:
                raise ValueError(f"unexpected Simple-IT threshold {stage} for {name}")
    shutil.copyfile(module, native / "primary/src/auth.rs")


def project_lock(lock_text):
    """Drop only packages unreachable without the optional Dispersed checkout.

    Keep every retained record verbatim except Cargo's disambiguating version
    suffix when the other version is no longer in the graph. No re-resolution.
    """
    from collections import defaultdict
    packages = tomllib.loads(lock_text)["package"]
    by_name = defaultdict(list)
    for i, pkg in enumerate(packages):
        by_name[pkg["name"]].append(i)
    pending = [i for i, pkg in enumerate(packages)
               if "source" not in pkg and not pkg["name"].startswith("simpleit-dispersed-")]
    keep = set()
    while pending:
        i = pending.pop()
        if i in keep:
            continue
        keep.add(i)
        for dep in packages[i].get("dependencies", ()):
            name, *spec = dep.split(" ", 2)
            choices = [j for j in by_name[name]
                       if (not spec or packages[j]["version"] == spec[0])
                       and (len(spec) < 2 or packages[j].get("source") == spec[1].strip("()"))]
            if len(choices) != 1:
                raise ValueError(f"ambiguous dependency in unified lock: {dep}")
            pending.append(choices[0])
    header, *entries = lock_text.split("[[package]]")
    if len(entries) != len(packages):
        raise ValueError("unexpected Cargo lock layout")
    unique = {name for name, ids in by_name.items() if len(ids) > 1 and len(keep.intersection(ids)) == 1}
    def short(match):
        return f' "{match[1]}",' if match[1] in unique else match[0]
    return header + "".join("[[package]]" + re.sub(r'^ "([^ "]+) [^"]+",$', short, entries[i], flags=re.M)
                              for i in sorted(keep))


def configure(workspace, upstream, variants):
    simpleit_threshold(workspace / "core/simple-it", variants["simpleit-mempool"])
    root = tomllib.loads((workspace / "Cargo.toml").read_text())["workspace"]
    member_paths = [workspace / name for name in dict.fromkeys([*root["members"], *RAPTR_MEMBERS])]
    for profile, source in variants.items():
        member_paths.extend(namespace_variant(profile, source))
    raptr = tomllib.loads((workspace / "core/raptr/node/Cargo.toml").read_text())
    defaults = dict(raptr["workspace"]["dependencies"])
    for dep in defaults.values():
        if isinstance(dep, dict) and "path" in dep:
            prefix = ".native-deps/" + RAPTR_PIN + "/"
            if prefix in dep["path"]:
                dep["path"] = os.path.relpath(upstream / dep["path"].split(prefix, 1)[1], workspace)
    for name, spec in root["dependencies"].items():
        previous = defaults.get(name)
        if isinstance(spec, str) and isinstance(previous, dict):
            defaults[name] = dict(previous, version=spec)
        else:
            defaults[name] = spec
    defaults["rocksdb"] = {"version": "=0.22.0", "features": ["lz4"]}
    defaults["rayon"] = "=1.12.0"
    used = set(root["dependencies"])
    for member in member_paths:
        dest = member / "Cargo.toml"
        text = raptr_paths(strip_workspace(dest.read_text()), member, upstream)
        if member == workspace / "core/moonshot":
            # The root workspace omits the upstream profiles. Reuse the
            # namespaced Autobahn crate in the unified native workspace.
            text += ('\n[features]\nsimpleit-lanes = ["dep:bls"]\n'
                     '[dependencies.bls]\npackage = "autobahn-crypto"\n'
                     'path = "../autobahn/profiles/normal/crypto"\noptional = true\n')
        if member == workspace / "shared/runtime-async":
            text = text.replace('rayon = "=1.9.0"', 'rayon = { workspace = true }')
        for section in [tomllib.loads(text), *tomllib.loads(text).get("target", {}).values()]:
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                used.update(k for k,v in section.get(kind, {}).items() if isinstance(v, dict) and v.get("workspace"))
        dest.write_text(text)
    main = workspace / "Cargo.toml"
    text = strip_workspace(main.read_text())
    text += '\n[workspace]\nresolver = "2"\nmembers = ' + toml_value([p.relative_to(workspace).as_posix() for p in member_paths]) + '\n'
    for section, data in (("workspace.package", raptr["workspace"]["package"]),
                          ("workspace.dependencies", {k: defaults[k] for k in sorted(used)}),
                          ("patch.crates-io", raptr["patch"]["crates-io"])):
        text += "\n[" + section + "]\n" + "".join(k + " = " + toml_value(v) + "\n" for k,v in data.items())
    text += '\n[profile.dev]\ndebug = 0\nincremental = false\n[profile.release]\ndebug = 0\nincremental = false\n'
    for name, profile in DEV_PACKAGE_PROFILES.items():
        text += "\n[profile.dev.package." + name + "]\n"
        text += "".join(k + " = " + toml_value(v) + "\n" for k,v in profile.items())
    main.write_text(text)
    if "simpleit-dispersed" in variants:
        shutil.copyfile(workspace / LOCK, workspace / "Cargo.lock")
    else:
        (workspace / "Cargo.lock").write_text(project_lock((workspace / LOCK).read_text()))


def read_preparation(directory):
    marker = directory / "preparation.json"
    if directory.is_symlink() or marker.is_symlink() or not marker.is_file():
        raise ValueError(f"unrecognized preparation directory: {directory}")
    info = json.loads(marker.read_bytes())
    if info.get("format") != "delugi-unified-source-v1" or info.get("generated_files") != tree(directory / "workspace"):
        raise ValueError(f"unverified generated build workspace: {directory}")
    if {p.name for p in directory.iterdir()} != {"preparation.json", "workspace"}:
        raise ValueError(f"unexpected files in generated preparation directory: {directory}")
    return info


def prepare(work, upstream, simpleit_checkout, sources):
    variants_requested = {p: v for p, v in NATIVE.items() if simpleit_checkout is not None or v != "dispersed"}
    key = hashlib.sha256(json.dumps([sources, variants_requested], sort_keys=True).encode()).hexdigest()
    snapshot = work / "prepared"
    backup = work / "prepared.previous"
    if backup.exists():
        read_preparation(backup)
        if not snapshot.exists():
            backup.rename(snapshot)
        else:
            read_preparation(snapshot)
            shutil.rmtree(backup)
    old = read_preparation(snapshot) if snapshot.exists() else None
    # Older snapshots can carry checkout timestamps even after being
    # regenerated over a newer target. Refresh those snapshots once.
    trusted_mtimes = old is not None and old.get("fresh_initial_mtimes") is True
    if not trusted_mtimes or old["input_key"] != key:
        with tempfile.TemporaryDirectory(dir=work, prefix=".unified-preparation-") as tmp:
            stage = Path(tmp)
            workspace = stage / "workspace"
            workspace.mkdir(parents=True)
            for name, expected in sources.items():
                dst = workspace / name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / name, dst)
                if sha(dst) != expected:
                    raise ValueError(f"source changed during preparation: {name}")
            package = workspace / "core/simple-it"
            variants = {}
            for profile, variant in variants_requested.items():
                if profile.startswith("autobahn"):
                    variants[profile] = workspace / "core/autobahn/profiles" / variant
                    continue
                base = package / "mempool"
                if variant == "dispersed":
                    subprocess.run([sys.executable, "-B", package / "dispersed/materialize.py",
                                    "--checkout", simpleit_checkout, "--inputs-root", workspace,
                                    "--output", stage / "dispersed"], check=True)
                    base = stage / "dispersed/workspace"
                subprocess.run([sys.executable, "-B", package / "evidence/materialize.py",
                                "--variant", profile, "--source", base, "--output", stage / profile], check=True)
                dest = package / "profiles" / variant
                dest.parent.mkdir(exist_ok=True)
                (stage / profile / "workspace").rename(dest)
                variants[profile] = dest
            before = {k: tree(v) for k, v in variants.items()}
            author = json.loads((workspace / "core/autobahn/PROFILES.json").read_bytes())["profiles"]
            for profile, variant in (("autobahn", "normal"), ("autobahn-blips", "blips")):
                base = dict(author[variant]["base_files_before_port_overlays"],
                            **author[variant]["recovery_overlays_sha256"])
                base.update(author[variant].get("threshold_overlays_sha256", {}))
                base.update(author[variant].get("port_overlays_sha256", {}))
                if base != before[profile]:
                    raise ValueError(f"unrecognized native source change in {profile}")
            configure(workspace, upstream, variants)
            identity = {"format": "delugi-unified-source-v1", "input_key": key, "raptr_archive_sha256": RAPTR_ARCHIVE_SHA,
                        "variant_input_sha256": before, "generated_files": tree(workspace)}
            identity["fresh_initial_mtimes"] = True
            write_json(stage / "preparation.json", identity)
            for name in ("dispersed", "simpleit-mempool", "simpleit-dispersed"):
                if (stage / name).exists():
                    shutil.rmtree(stage / name)
            for name, digest in identity["generated_files"].items():
                dest = workspace / name
                if trusted_mtimes and old["generated_files"].get(name) == digest:
                    previous = (snapshot / "workspace" / name).stat()
                    os.utime(dest, ns=(previous.st_atime_ns, previous.st_mtime_ns))
                else:
                    # Cargo uses mtimes. The target may outlive the workspace,
                    # including when a source copy predates a stale binary.
                    os.utime(dest, None)
            if old is not None:
                snapshot.rename(backup)
            try:
                stage.rename(snapshot)
            except BaseException:
                if backup.exists() and not snapshot.exists():
                    backup.rename(snapshot)
                raise
            if backup.exists():
                shutil.rmtree(backup)
    return snapshot / "workspace", read_preparation(snapshot)


def cargo_env(cargo_home, offline):
    env = os.environ.copy()
    forbidden = {"RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS",
                 "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
                 "CARGO_BUILD_TARGET", "CARGO_BUILD_RUSTFLAGS", "ROCKSDB_LIB_DIR", "ROCKSDB_INCLUDE_DIR"}
    overrides = [k for k,v in env.items() if v and (k in forbidden
                 or (k.startswith("CARGO_TARGET_") and k.endswith("_RUSTFLAGS")))]
    if overrides or env.get("RUSTFLAGS", "").split() not in ([], ["--cfg", "tokio_unstable"]):
        raise ValueError(f"custom Rust compiler, target, RocksDB or Rust flags in unified profile: {sorted(overrides) or ['RUSTFLAGS']}")
    if cargo_home:
        env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_NET_OFFLINE"] = "true" if offline else "false"
    env["CARGO_INCREMENTAL"] = "0"
    if sys.platform == "darwin":
        # The Aptos native C prerequisites compile fdopen against the selected Xcode SDK.
        flags = env.get("CFLAGS", "").split()
        if "-Dfdopen=fdopen" not in flags:
            env["CFLAGS"] = (env.get("CFLAGS", "") + " -Dfdopen=fdopen").strip()
        brew = shutil.which("brew")
        if not env.get("LIBCLANG_PATH") and brew:
            lib = Path(brew).parent.parent / "opt/llvm@14/lib"
            if (lib / "libclang.dylib").is_file():
                env["LIBCLANG_PATH"] = str(lib)
        if not env.get("LIBCLANG_PATH") and shutil.which("xcrun"):
            clang = Path(subprocess.check_output(["xcrun", "--find", "clang"], text=True).strip())
            lib = clang.parent.parent / "lib"
            if (lib / "libclang.dylib").is_file():
                env["LIBCLANG_PATH"] = str(lib)
                sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
                resource = subprocess.check_output([clang, "-print-resource-dir"], text=True).strip()
                import shlex
                flags = shlex.join(["-isysroot", sdk, "-resource-dir", resource])
                env["BINDGEN_EXTRA_CLANG_ARGS"] = (env.get("BINDGEN_EXTRA_CLANG_ARGS", "") + " " + flags).strip()
    env["RUSTFLAGS"] = "--cfg tokio_unstable"
    return env


def cargo_configs(workspace, env):
    paths = [p / ".cargo" for p in [workspace, *workspace.parents]]
    paths.append(Path(env.get("CARGO_HOME") or Path.home() / ".cargo").resolve())
    configs = {}
    for directory in paths:
        for name in ("config", "config.toml"):
            path = directory / name
            if not path.is_file():
                continue
            data = tomllib.loads(path.read_text())
            build = data.get("build", {})
            changed = {"target", "rustc", "rustc-wrapper", "rustc-workspace-wrapper", "rustflags"} & build.keys()
            if (changed or data.get("patch") or data.get("paths")
                    or any("rustflags" in d for d in data.get("target", {}).values())
                    or any(k.startswith(("RUST", "CARGO_")) for k in data.get("env", {}))):
                raise ValueError(f"unsupported compiler or source override in Cargo configuration: {path}")
            configs[str(path)] = sha(path)
    return configs


def verify_external(metadata, lockfile):
    """Verify every resolved registry archive and Git checkout against the pinned package identity."""
    lock = tomllib.loads(lockfile.read_text())["package"]
    locked = {(p["name"], p["version"], p.get("source")): p for p in lock}
    registry, git_trees = {}, {}
    git_env = dict(checked_git_environment(), GIT_OPTIONAL_LOCKS="0")
    for package in metadata["packages"]:
        source = package["source"]
        if not source:
            continue
        name, version = package["name"], package["version"]
        pinned = locked[(name, version, source)]
        crate = Path(package["manifest_path"]).parent
        if source.startswith("registry+"):
            archive = crate.parents[2] / "cache" / crate.parent.name / (crate.name + ".crate")
            checksum = sha(archive)
            if checksum != pinned["checksum"]:
                raise ValueError(f"external registry checksum mismatch for {name} {version}")
            registry[str(package["id"])] = checksum
        elif source.startswith("git+"):
            top = subprocess.check_output(["git", "-C", crate, "rev-parse", "--show-toplevel"],
                                          env=git_env, text=True).strip()
            commit = source.rsplit("#", 1)[1]
            if top not in git_trees:
                head = subprocess.check_output(["git", "-C", top, "rev-parse", "HEAD"], env=git_env, text=True).strip()
                changes = subprocess.check_output(["git", "-C", top, "status", "--porcelain", "--untracked-files=all"],
                                                  env=git_env, text=True).splitlines()
                if head != commit or any(line != "?? .cargo-ok" for line in changes):
                    raise ValueError(f"external Git source differs for {name} {version}")
                git_trees[top] = commit
            elif git_trees[top] != commit:
                raise ValueError(f"external Git commit conflicts for {name} {version}")
        else:
            raise ValueError(f"unsupported source identity for {name}: {source}")
    return {"registry": registry, "git_commits": sorted(set(git_trees.values()))}


def independent_directory(path, checkout):
    return path != checkout and not path.is_relative_to(checkout) and not checkout.is_relative_to(path)


def binary_inputs(binary, workspace, sources, generated):
    """Read Cargo's per-product link dependency information (make-escaped paths)."""
    import shlex
    depinfo = binary.with_suffix(".d").read_text().replace("\\\n", " ")
    result = []
    for name in shlex.split(depinfo.split(": ", 1)[1].splitlines()[0], posix=True):
        p = Path(name).resolve()
        if p.is_relative_to(workspace):
            rel = p.relative_to(workspace).as_posix()
            if rel not in generated:
                raise ValueError(f"unrecorded compiled input to {binary.name}: {rel}")
            result.append(rel)
    result = sorted(set(result))
    if not result:
        raise ValueError(f"missing local compiler inputs for {binary.name}")
    return [name for name in result if name in sources and sources[name] == generated[name]], result


def build_products(command, workspace, env, metadata, directory, products=PRODUCTS):
    """Check what Cargo actually compiled, including features, package IDs and emitted executables."""
    packages = {p["id"]: p["name"] for p in metadata["packages"]}
    expected = {name: package for package, names in products.items() for name in names}
    features, emitted = {}, set()
    tracked = {"common-node", "delugi-core", "raptr", "raptr-qs", "raptr-shared-node", *products}
    with subprocess.Popen(command, cwd=workspace, env=env, stdout=subprocess.PIPE, text=True) as cargo:
        for line in cargo.stdout:
            item = json.loads(line)
            if item["reason"] != "compiler-artifact":
                continue
            package = packages.get(item["package_id"])
            if package in tracked:
                selected = sorted(item["features"])
                if package in features and features[package] != selected:
                    raise ValueError(f"ambiguous compilation features for {package}")
                features[package] = selected
            target = item["target"]["name"]
            if target in expected and item["executable"]:
                if package != expected[target] or Path(item["executable"]).resolve() != directory / target:
                    raise ValueError(f"Cargo emitted an unexpected executable for {target}")
                emitted.add(target)
        if cargo.wait():
            raise subprocess.CalledProcessError(cargo.returncode, command)
    if emitted != set(expected) or tracked - features.keys():
        raise ValueError(f"incomplete native build: missing binaries {set(expected) - emitted}, "
                         f"missing compiled packages {tracked - features.keys()}")
    return features


def run(args):
    work = args.work_dir.resolve()
    target = args.target_dir.resolve() if args.target_dir else work / "target"
    if (not independent_directory(work, ROOT) or not independent_directory(target, ROOT) or args.jobs < 1
            or work.is_relative_to(target)
            or any(target.is_relative_to(work / n) for n in ("upstream", "sources", "prepared", "prepared.previous"))):
        raise ValueError("use external work and target directories and a positive job count")
    flags = ["--locked"] + ([] if args.online else ["--offline"])
    env = cargo_env(args.cargo_home.resolve() if args.cargo_home else None, not args.online)
    toolchain = toolchain_name(args.toolchain)
    if not args.online and toolchain == RUST:
        installed = subprocess.check_output(["rustup", "toolchain", "list"], text=True)
        if not any(line.startswith(RUST + "-") for line in installed.splitlines()):
            raise ValueError(f"install the pinned compiler with rustup toolchain install {RUST}, or use --online")
    # The isolated Linux builder installs the pinned distribution in its
    # private PATH without rustup proxies. Both paths enforce the same release.
    selector = [] if toolchain == "system" else ["+" + toolchain]
    compiler = subprocess.check_output(["rustc", *selector, "-vV"], env=env, text=True)
    if f"\nrelease: {RUST}\n" not in compiler:
        raise ValueError(f"unified build requires Rust {RUST}, select it with --toolchain")
    cargo = ["cargo", *selector]
    host = next(row.split(": ", 1)[1] for row in compiler.splitlines() if row.startswith("host: "))
    with build_lock(work / ".source.lock"), build_lock(target / ".unified.lock"):
        if any((work / n).is_symlink() for n in ("upstream", "sources", "prepared", "prepared.previous")):
            raise ValueError("unified build input directories cannot be symlinks")
        sources = inputs()
        raptr_repo = source_repository(args.raptr_repo, work, "raptr", "https://github.com/aptos-labs/aptos-core.git",
                                       RAPTR_PIN, args.online)
        simpleit_pin = json.loads((ROOT / "core/simple-it/dispersed/sources.json").read_bytes())["upstream_git_commit"]
        subset = getattr(args, "without_dispersed", False)
        if subset and (args.online or args.simpleit_dispersed_repo):
            raise ValueError("the mempool-only Simple-IT build is for offline use without Dispersed")
        products = {k: v for k, v in PRODUCTS.items() if not subset or k != "simpleit-dispersed-native"}
        simpleit_repo = None if subset else source_repository(args.simpleit_dispersed_repo, work, "simpleit-dispersed",
                                         "https://github.com/qyu100/Simple-IT.git", simpleit_pin, args.online)
        upstream = aptos_sources(raptr_repo, work)
        workspace, identity = prepare(work, upstream, simpleit_repo, sources)
        config_hashes = cargo_configs(workspace, env)
        features = [name + "-native/benchmark" for name in NATIVE if name + "-native" in products]
        features.append("delugi-moonshot/simpleit-lanes")
        proc = subprocess.run([*cargo, "metadata", "--format-version", "1", "--filter-platform", host,
                               "--features", ",".join(features), *flags],
                              cwd=workspace, env=env, check=True, stdout=subprocess.PIPE)
        metadata = json.loads(proc.stdout)
        external = verify_external(metadata, workspace / "Cargo.lock")
        print(f"Unified lock verified for {host}: {len(metadata['workspace_members'])} members, "
              f"{len(metadata['resolve']['nodes'])} resolved packages", flush=True)
        if args.prepare_only:
            print(workspace / "Cargo.toml")
            return
        mode = "release" if args.release else "debug"
        directory = target / mode
        receipt = directory / "unified-build.json"
        if directory.is_symlink() or receipt.is_symlink():
            raise ValueError(f"unexpected symlink in build output: {directory}")
        if receipt.exists():
            if json.loads(receipt.read_bytes()).get("format") != "delugi-unified-build-v1":
                raise ValueError(f"refusing to replace a receipt from another producer: {receipt}")
            receipt.unlink()
        command = [*cargo, "build", *flags, "--jobs", str(args.jobs), "--target-dir", str(target)]
        if args.release:
            command.append("--release")
        for package, binaries in products.items():
            command += ["-p", package]
            for name in binaries:
                command += ["--bin", name]
        command += ["--features", ",".join(features), "--message-format=json-render-diagnostics"]
        compiled_features = build_products(command, workspace, env, metadata, directory, products)
        after = tree(workspace)
        if (after != identity["generated_files"] or inputs() != sources or cargo_configs(workspace, env) != config_hashes
                or verify_external(metadata, workspace / "Cargo.lock") != external):
            raise ValueError("build inputs changed during compilation")
        artifacts, compiled, linked = {}, {}, {}
        for name in (name for group in products.values() for name in group):
            binary = directory / name
            compiled[name], linked[name] = binary_inputs(binary, workspace, sources, after)
            artifacts[name] = {"file": name, "sha256": sha(binary), "bytes": binary.stat().st_size}
        write_json(receipt, {"format": "delugi-unified-build-v1", "status": "built", "sources": sources,
                             "lock_sha256": sha(ROOT / LOCK), "compiled_lock_sha256": sha(workspace / "Cargo.lock"),
                             "excluded_profiles": ["simpleit-dispersed"] if subset else [], "rustc": compiler, "profile": mode,
                             "cargo": subprocess.check_output([*cargo, "-V"], env=env, text=True).strip(),
                             "features": features, "compiled_features": compiled_features, "artifacts": artifacts, "command": command,
                             "environment": {k: v for k, v in env.items() if k.startswith(("CARGO_PROFILE_", "CARGO_TARGET_"))
                                 or k in {"RUSTFLAGS", "RUSTDOCFLAGS", "CC", "CXX", "AR", "CFLAGS", "CXXFLAGS",
                                          "LIBCLANG_PATH", "BINDGEN_EXTRA_CLANG_ARGS", "Z_LIB_DIR", "CARGO_INCREMENTAL"}},
                             "compiled_repo_inputs": compiled, "linked_sources": linked,
                             "cargo_config_sha256": config_hashes, "external_dependencies": external,
                             "dev_package_profiles": DEV_PACKAGE_PROFILES,
                             "generated_files": after, "upstream_raptr": RAPTR_ARCHIVE_SHA,
                             "variant_inputs": identity["variant_input_sha256"]})
        print(receipt)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--raptr-repo", default=os.environ.get("DELUGI_RAPTR_REPO"), type=Path, help="Git checkout containing the pinned Aptos/Raptr commit")
    p.add_argument("--simpleit-dispersed-repo", default=os.environ.get("DELUGI_SIMPLEIT_DISPERSED_REPO"), type=Path, help="Git checkout containing the pinned author commit")
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    p.add_argument("--work-dir", default=cache / "delugi/unified", type=Path, help="Reusable external build-input and target location")
    p.add_argument("--target-dir", type=Path, help="Override the shared external Cargo target")
    p.add_argument("--cargo-home", type=Path, help="Shared Cargo registry and Git cache")
    p.add_argument("--toolchain", help=f"Rustup toolchain or system PATH with rustc {RUST}")
    p.add_argument("--jobs", type=int, default=2)
    p.add_argument("--without-dispersed", action="store_true",
                   help="Offline subset for Simple-IT Mempool campaigns without a Dispersed Git checkout")
    p.add_argument("--prepare-only", action="store_true", help="Verify the shared manifest and lock without compiling")
    p.add_argument("--release", action="store_true")
    p.add_argument("--online", action="store_true", help="Fetch missing pinned Git inputs, toolchain and Cargo dependencies")
    run(p.parse_args())


if __name__ == "__main__":
    main()
