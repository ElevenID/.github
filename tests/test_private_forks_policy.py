from __future__ import annotations

import copy
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1] / ".github/actions/open-source-audit"))
import audit  # noqa: E402
import private_forks_policy as policy  # noqa: E402


FIXTURES = json.loads((Path(__file__).parent / "fixtures/private_fork_workflows.json").read_text())
CODEQL_CASES = (
    (0, "preflight", "vars.PRIVATE_FORKS_ENABLED == 'true' && matrix.language == 'rust'"),
    (1, "test-rust-services", "vars.PRIVATE_FORKS_ENABLED == 'true' && steps.scope.outputs.analyze == 'true' && steps.test_only.outputs.skip != 'true'"),
)


class OrganizationObservationBindingTests(unittest.TestCase):
    def test_organization_observation_files_match_the_caller_pins(self):
        root = Path(__file__).resolve().parents[1]
        path = root / ".github/workflows/behavior-observations.yml"
        document = policy.yaml.load(path.read_text(encoding="utf-8"), Loader=policy.WorkflowLoader)
        inputs = document["jobs"]["behavior-observations"]["with"]
        for role in ("harness", "subject"):
            with self.subTest(role=role):
                content = (root / inputs[f"{role}-path"]).read_bytes()
                self.assertEqual("sha256:" + hashlib.sha256(content).hexdigest(), inputs[f"{role}-sha256"])


class RestrictedPublisherPolicyTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "Bash integration runs on hosted Linux")
    def test_restricted_build_diagnostics_stay_out_of_public_log(self):
        source = Path(__file__).resolve().parents[1]
        workflow = source / policy.RESTRICTED_PUBLISHER
        document = policy.yaml.load(workflow.read_text(encoding="utf-8"), Loader=policy.WorkflowLoader)
        run = next(step["run"] for step in document["jobs"]["publish"]["steps"]
                   if step.get("id") == "publish")
        self.assertIn('rm -f -- "$build_log"', run)  # EXIT trap clears failed builds.
        start = run.index("if ! docker buildx build")
        end = run.index('digest="$(jq', start)
        build = run[start:end]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / "docker"
            fake.write_text("#!/usr/bin/env bash\n"
                            "printf '%s\\n' \"$PRIVATE_SENTINEL\"\n"
                            "printf '%s\\n' \"$PRIVATE_SENTINEL\" >&2\n"
                            "exit \"$FAKE_BUILD_EXIT\"\n", encoding="utf-8")
            fake.chmod(0o755)
            sentinel = "PRIVATE-VENDOR-SOURCE-SENTINEL"
            for exit_code in (0, 17):
                with self.subTest(exit_code=exit_code):
                    log = root / "private-build.log"
                    script = ('set -eo pipefail\n'
                              f'build_log={shlex.quote(str(log))}\n'
                              'trap \'rm -f -- "$build_log"\' EXIT\n'
                              + build)
                    environment = os.environ.copy()
                    environment.update(PATH=str(root) + os.pathsep + environment.get("PATH", ""),
                                       PRIVATE_SENTINEL=sentinel, FAKE_BUILD_EXIT=str(exit_code))
                    result = subprocess.run([shutil.which("bash") or "bash", "-c", script],
                                            cwd=root, env=environment, capture_output=True,
                                            text=True, timeout=10)
                    self.assertEqual(0 if exit_code == 0 else 1, result.returncode)
                    self.assertNotIn(sentinel, result.stdout)
                    self.assertNotIn(sentinel, result.stderr)
                    self.assertFalse(log.exists())
                    if exit_code:
                        self.assertIn("Restricted runtime build failed", result.stderr)

    @unittest.skipIf(sys.platform == "win32", "Bash integration runs on hosted Linux")
    def test_restricted_evidence_build_and_private_pulls_hide_diagnostics(self):
        source = Path(__file__).resolve().parents[1]
        document = policy.yaml.load(
            (source / policy.RESTRICTED_PUBLISHER).read_text(encoding="utf-8"),
            Loader=policy.WorkflowLoader,
        )
        steps = document["jobs"]["publish"]["steps"]
        runtime = next(step["run"] for step in steps if step.get("id") == "publish")
        evidence = next(step["run"] for step in steps if step.get("id") == "evidence")
        snippets = {
            "runtime-pull": (
                runtime[runtime.index('if ! docker pull "$image_digest"'):runtime.index('runtime_manifest=')],
                "Restricted runtime pull failed",
            ),
            "evidence-build": (
                evidence[evidence.index("if ! docker buildx build --push"):evidence.index('digest="$(jq')],
                "Restricted evidence build failed",
            ),
            "evidence-pull": (
                evidence[evidence.index('if ! docker pull "$evidence_image"'):evidence.index('docker image inspect', evidence.index('if ! docker pull "$evidence_image"'))],
                "Restricted evidence pull failed",
            ),
        }
        self.assertIn('rm -f -- "$pull_log"', runtime)
        self.assertIn('rm -f -- "$evidence_log"', evidence)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fake = root / "docker"
            fake.write_text(
                "#!/usr/bin/env bash\n"
                "printf '%s\\n' \"$PRIVATE_SENTINEL\"\n"
                "printf '%s\\n' \"$PRIVATE_SENTINEL\" >&2\n"
                "exit \"$FAKE_EXIT\"\n", encoding="utf-8",
            )
            fake.chmod(0o755)
            for name, (snippet, fixed_message) in snippets.items():
                for exit_code in (0, 17):
                    with self.subTest(name=name, exit_code=exit_code):
                        log = root / f"{name}.log"
                        script = (
                            "set -eo pipefail\n"
                            f"pull_log={shlex.quote(str(log))}\n"
                            f"evidence_log={shlex.quote(str(log))}\n"
                            'image_digest=private-image\n'
                            'evidence_image=private-evidence\n'
                            'trap \'rm -f -- "$pull_log" "$evidence_log"\' EXIT\n'
                            + snippet
                        )
                        environment = os.environ.copy()
                        environment.update(
                            PATH=str(root) + os.pathsep + environment.get("PATH", ""),
                            PRIVATE_SENTINEL="PRIVATE-EVIDENCE-SOURCE-SENTINEL",
                            FAKE_EXIT=str(exit_code), RUNNER_TEMP=str(root),
                            GITHUB_SHA="a" * 40, GITHUB_RUN_ID="1", GITHUB_RUN_ATTEMPT="1",
                        )
                        result = subprocess.run(
                            [shutil.which("bash") or "bash", "-c", script],
                            cwd=root, env=environment, capture_output=True,
                            text=True, timeout=10,
                        )
                        self.assertEqual(0 if exit_code == 0 else 1, result.returncode)
                        self.assertNotIn("PRIVATE-EVIDENCE-SOURCE-SENTINEL", result.stdout)
                        self.assertNotIn("PRIVATE-EVIDENCE-SOURCE-SENTINEL", result.stderr)
                        self.assertFalse(log.exists())
                        if exit_code:
                            self.assertIn(fixed_message, result.stderr)

    def test_exact_publisher_and_transitive_closure_are_required(self):
        source = Path(__file__).resolve().parents[1]
        content = (source / policy.RESTRICTED_PUBLISHER).read_text(encoding="utf-8")
        def findings(root, text=content, repository="ElevenID/.github", workflow_path=policy.RESTRICTED_PUBLISHER):
            return policy.workflow_secret_findings(root, text, repository, workflow_path=workflow_path)
        self.assertEqual([], findings(source))
        self.assertTrue(findings(source, repository="ElevenID/marty-ui"))
        self.assertTrue(findings(source, workflow_path=".github/workflows/other.yml"))
        self.assertTrue(findings(source, text=content + "\n# changed workflow\n"))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for relative in policy.RESTRICTED_PUBLISHER_FILES:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text((source / relative).read_text(encoding="utf-8"), encoding="utf-8")
            for name in policy.RESTRICTED_SCRIPT_NAMES:
                target = root / "scripts" / name
                if not target.exists():
                    target.write_text("# unused sibling\n", encoding="utf-8")
            self.assertEqual([], findings(root))
            for relative in policy.RESTRICTED_PUBLISHER_FILES:
                with self.subTest(relative=relative):
                    target = root / relative
                    original = target.read_bytes()
                    target.write_bytes(original + b"\n# unreviewed\n")
                    self.assertTrue(findings(root))
                    target.write_bytes(original)
            for name in ("json.py", "__init__.py"):
                target = root / "scripts" / name
                target.write_text("# import injection\n", encoding="utf-8")
                self.assertTrue(findings(root))
                target.unlink()
            document = policy.yaml.load(content, Loader=policy.WorkflowLoader)
            self.assertEqual("1", document["env"]["PYTHONDONTWRITEBYTECODE"])
            steps = document["jobs"]["publish"]["steps"]
            guard = steps[1]["run"]
            self.assertIn("Reject Python import caches", steps[1]["name"])
            self.assertNotIn("python", guard.lower())
            for step in steps:
                if (step.get("env", {}).get("PRIVATE_FORKS_READ_TOKEN")
                        or step.get("name") == "Require existing private runtime package"):
                    self.assertTrue(step["run"].startswith(guard))
            self.assertEqual(0, subprocess.run(["bash", "-c", guard], cwd=root).returncode)
            # Unchecked-hash caches execute even when the reviewed .py bytes
            # remain identical. Prove the attack, then prove shell admission
            # stops it before the first repository Python import.
            trusted = root / "scripts/rust_runtime_bundle.py"
            original = trusted.read_bytes()
            marker = root / "bytecode-executed"
            payload = root / "payload.py"
            payload.write_text(f"from pathlib import Path\nPath({str(marker)!r}).touch()\n")
            cached = Path(importlib.util.cache_from_source(str(trusted)))
            py_compile.compile(str(payload), cfile=str(cached), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            command = shlex.quote(sys.executable) + " -B -c " + shlex.quote(
                f"import sys; sys.path.insert(0, {str(root / 'scripts')!r}); import rust_runtime_bundle")
            self.assertEqual(0, subprocess.run(["bash", "-c", command], cwd=root).returncode)
            self.assertTrue(marker.exists())
            marker.unlink()
            self.assertEqual(original, trusted.read_bytes())
            self.assertTrue(findings(root))
            self.assertNotEqual(0, subprocess.run(["bash", "-c", guard + command], cwd=root).returncode)
            self.assertFalse(marker.exists())
            cached.unlink()
            cached.parent.rmdir()
            for name in ("injected.pyc", "injected.pyo"):
                target = root / "scripts" / name
                target.write_bytes(b"unreviewed bytecode")
                self.assertTrue(findings(root))
                self.assertNotEqual(0, subprocess.run(["bash", "-c", guard], cwd=root).returncode)
                target.unlink()
            for name in ("__pycache__", "linked.py"):
                target = root / "scripts" / name
                target.symlink_to(root)
                self.assertTrue(findings(root))
                self.assertNotEqual(0, subprocess.run(["bash", "-c", guard], cwd=root).returncode)
                target.unlink()
            self.assertEqual([], findings(root))


class PrivateForkPolicyTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.fixture = copy.deepcopy(FIXTURES[0])
        self.document = self.fixture["document"]
        self.job = self.document["jobs"]["preflight"]
        self.check, self.fetch = self.job["steps"]
        (self.root / "LICENSE").write_text("test license\n")
        # Unit tests use local stand-ins for reviewed implementations. The real
        # six consumer trees are also audited as an integration validation.
        targets = sorted({step.get("with", {}).get("target", "")
                          for fixture in FIXTURES for job in fixture["document"]["jobs"].values()
                          for step in job["steps"]})
        files = {policy.HELPER: "reviewed helper enforces HTTPS host/path and event trust\n"}
        for path in {**policy.DOCKER_FILES, **policy.PRODUCT_FILES}:
            files[path] = "reviewed fixture for " + path + "\n"
        files["rust/services/Dockerfile.ci"] += "\n".join("FROM runtime AS " + target for target in targets if target)
        digests = {}
        for relative, content in files.items():
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            digests[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(policy, "HELPER_SHA256", digests[policy.HELPER]).start()
        mock.patch.dict(policy.ADDITIONAL_HELPER_SHA256, {
            repository: digests[policy.HELPER]
            for repository in policy.ADDITIONAL_HELPER_SHA256
        }, clear=True).start()
        mock.patch.dict(policy.DOCKER_FILES, {p: digests[p] for p in policy.DOCKER_FILES}, clear=True).start()
        mock.patch.dict(policy.PRODUCT_FILES, {p: digests[p] for p in policy.PRODUCT_FILES}, clear=True).start()

    def findings(self, document=None, repository=None, *, repository_id=None):
        return policy.workflow_secret_findings(
            self.root, policy.yaml.safe_dump(document or self.document, sort_keys=False),
            repository or self.fixture["repository"], repository_id=repository_id,
        )

    def reject(self, text):
        self.assertIn(text, "\n".join(self.findings()))

    def docker_fixture(self):
        self.fixture = copy.deepcopy(next(f for f in FIXTURES if f["workflow"] == "cd.yml"))
        self.document = self.fixture["document"]
        self.job = self.document["jobs"]["build-services"]
        self.check, self.fetch, _ = self.job["steps"]

    def test_managed_postgres_context_only_excludes_two_additional_test_sources(self):
        self.docker_fixture()
        fixture = Path(__file__).parent / "fixtures/marty-ui-provider-neutral-services-Dockerfile.migrations.dockerignore"
        previous = fixture.read_bytes()
        anchor = b"rust/crates/selfhost-acceptance/tests/native_kms_schema_contract.rs\n"
        extra = (b"rust/crates/selfhost-acceptance/tests/managed_postgres_contract.rs\n"
                 b"rust/crates/selfhost-acceptance/tests/support/managed_postgres.rs\n")
        self.assertEqual(previous.count(anchor), 1)
        candidate = previous.replace(anchor, anchor + extra)
        path = self.root / "services/Dockerfile.migrations.dockerignore"
        path.write_bytes(candidate)
        self.assertEqual([], self.findings())
        path.write_bytes(candidate + b"!**/.cargo\n")
        self.reject("reviewed file changed: services/Dockerfile.migrations.dockerignore")

    def test_exact_delegated_use_runtime_copy_preserves_previous_recipe(self):
        self.docker_fixture()
        fixture = Path(__file__).parent / "fixtures/marty-ui-provider-neutral.Dockerfile"
        original = fixture.read_bytes()
        anchor = b"COPY --from=rust-service-builder /build/rust/target/release/marty-signing-keys /usr/local/bin/marty-signing-keys\n"
        self.assertEqual(original.count(anchor), 1)
        candidate = original.replace(anchor, anchor + anchor.replace(b"marty-signing-keys", b"marty-delegated-use"))
        path = self.root / "services/Dockerfile"
        for reviewed in (original, candidate):
            path.write_bytes(reviewed)
            self.assertEqual([], self.findings())
        path.write_bytes(candidate + b"COPY . /app\n")
        self.reject("reviewed file changed: services/Dockerfile")

    def test_exact_delegated_owner_migration_recipe_and_contract_inputs(self):
        self.docker_fixture()
        fixtures = Path(__file__).parent / "fixtures"
        recipe = (fixtures / "marty-ui-provider-neutral-migration.Dockerfile").read_bytes()
        context = (fixtures / "marty-ui-provider-neutral-services-Dockerfile.migrations.dockerignore").read_bytes()
        contracts = (
            b"http-charset-headers-oracle.json", b"http-euc-kr-codec.json",
            b"http-gb18030-codec.json", b"http-single-byte-codecs.json",
            b"http-unicode-text-oracle.json", b"organization-permission-catalog.json",
        )
        folders = (b"http-iso2022-codecs", b"http-multibyte-codecs")
        recipe_anchor = b"COPY contracts/issuer-identity-inspection-response.json /build/contracts/issuer-identity-inspection-response.json\n"
        recipe = recipe.replace(recipe_anchor, recipe_anchor
            + b"COPY " + b" ".join(b"contracts/" + name for name in contracts) + b" /build/contracts/\n"
            + b"".join(b"COPY contracts/" + name + b" /build/contracts/" + name + b"\n" for name in folders))
        command = b"marty-delegated-use-migrate"
        recipe = recipe.replace(
            b"--bin marty-demo-vendor-seed\n",
            b"--bin marty-demo-vendor-seed \\\n    && cargo build --locked --release -p marty-delegated-use --bin " + command + b"\n",
        )
        copy_seed = b"COPY --from=rust-migration-builder /build/rust/target/release/marty-demo-vendor-seed /usr/local/bin/marty-demo-vendor-seed\n"
        recipe = recipe.replace(copy_seed, copy_seed + copy_seed.replace(b"marty-demo-vendor-seed", command))
        managed_anchor = b"rust/crates/selfhost-acceptance/tests/native_kms_schema_contract.rs\n"
        context = context.replace(managed_anchor, managed_anchor
            + b"rust/crates/selfhost-acceptance/tests/managed_postgres_contract.rs\n"
            + b"rust/crates/selfhost-acceptance/tests/support/managed_postgres.rs\n")
        context_anchor = b"!contracts/issuer-identity-inspection-response.json\n"
        context = context.replace(context_anchor, context_anchor
            + b"".join(b"!contracts/" + name + b"\n" for name in contracts)
            + b"".join(b"!contracts/" + name + b"/\n!contracts/" + name + b"/*.json\n" for name in folders))
        for path, candidate, broadening in (
            ("services/Dockerfile.migrations", recipe, b"COPY . /app\n"),
            ("services/Dockerfile.migrations.dockerignore", context, b"!contracts/**\n"),
        ):
            (self.root / path).write_bytes(candidate)
            self.assertEqual([], self.findings())
            (self.root / path).write_bytes(candidate + broadening)
            self.reject("reviewed file changed: " + path)
            (self.root / path).write_bytes(candidate)

    def test_native_feature_recipe_adds_only_three_fixed_release_binaries(self):
        self.docker_fixture()
        fixture = Path(__file__).parent / "fixtures/marty-ui-provider-neutral.Dockerfile"
        original = fixture.read_bytes()
        signing = b"COPY --from=rust-service-builder /build/rust/target/release/marty-signing-keys /usr/local/bin/marty-signing-keys\n"
        delegated = signing.replace(b"marty-signing-keys", b"marty-delegated-use")
        self.assertEqual(original.count(signing), 1)
        previous = original.replace(signing, signing + delegated)
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         "1de631484400e92d58b87f93f57b5abbd3e902dfe7ed7c2f27d5a6dcee14e5bc")
        candidate = previous.replace(delegated, delegated
            + delegated.replace(b"marty-delegated-use", b"marty-delegation-approval")
            + delegated.replace(b"marty-delegated-use", b"marty-delegation-commands"))
        bootstrap = signing.replace(b"marty-signing-keys", b"marty-passport-tls-bootstrap")
        self.assertEqual(candidate.count(bootstrap), 1)
        candidate = candidate.replace(bootstrap, bootstrap
            + bootstrap.replace(b"marty-passport-tls-bootstrap", b"marty-feature-identity-bootstrap"))
        self.assertEqual(hashlib.sha256(candidate).hexdigest(),
                         "dca5ba4106b4058d8c360fd87fa3c4a862989b3fbf4f9e27070cd0b7fda6833e")
        path = self.root / "services/Dockerfile"
        for reviewed in (previous, candidate):
            path.write_bytes(reviewed)
            self.assertEqual([], self.findings())
        for changed in (candidate + b"COPY . /app\n",
                        candidate + b"COPY --from=rust-service-builder /opt/private-cargo /opt/private-cargo\n",
                        candidate.replace(b"--mount=type=secret", b"--mount=type=bind")):
            with self.subTest(digest=hashlib.sha256(changed).hexdigest()):
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile")
        path.write_bytes(candidate)
        (self.root / "services/Dockerfile.migrations").write_bytes(candidate)
        self.reject("reviewed file changed: services/Dockerfile.migrations")

    def test_private_cold_selfhost_recipe_only_changes_dependency_precompile(self):
        self.docker_fixture()
        fixture = Path(__file__).parent / "fixtures/marty-ui-reviewed-pinned-chef.Dockerfile"
        previous = fixture.read_bytes()
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         "a5da168215939a2202a0deb01db9d78f1c671f7446d6eb365b7db071ff2bcc6b")
        prefix, dependency_tail = previous.split(b'RUN --mount=type=cache,id=marty-public-cargo-registry', 1)
        postfix = dependency_tail[dependency_tail.index(b'\nFROM rust-service-dependencies AS rust-service-builder\n'):]
        dependency_build = (
            b'# A private cold CI runner cannot import a shared dependency layer.\n'
            b'ARG MARTY_COLD_CI_BUILD=false\n'
            b'RUN --mount=type=cache,id=marty-public-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \\\n'
            b'    --mount=type=cache,id=marty-public-cargo-git,target=/usr/local/cargo/git,sharing=locked \\\n'
            b'    --mount=type=secret,id=sccache_token \\\n'
            b'    --mount=type=secret,id=sccache_url \\\n'
            b'    --mount=type=secret,id=sccache_mode \\\n'
            b'    if [ "$PRIVATE_FORKS_ENABLED" = true ] && [ "$MARTY_COLD_CI_BUILD" = true ]; then \\\n'
            b"      printf '%s\\n' 'Compiling dependencies in the source build on this private cold CI runner.'; \\\n"
            b'    else \\\n'
            b'      run-public-rust-build cargo chef cook --locked --release --workspace --recipe-path recipe.json; \\\n'
            b'    fi\n'
        )
        candidate = prefix + dependency_build + postfix
        self.assertEqual(hashlib.sha256(candidate).hexdigest(),
                         "ad5e55e71e92d1a9e82e1577ca3c019b1d2a3686f3d732efe1eeba1d6fb322ea")
        path = self.root / "services/Dockerfile"
        for reviewed in (previous, candidate):
            path.write_bytes(reviewed)
            self.assertEqual([], self.findings())
        for changed in (
            candidate.replace(b"ARG MARTY_COLD_CI_BUILD=false", b"ARG MARTY_COLD_CI_BUILD=true"),
            candidate.replace(b"id=private_forks_read_token", b"id=alternate_reader"),
            candidate + b"COPY . /app\n",
        ):
            with self.subTest(digest=hashlib.sha256(changed).hexdigest()):
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile")
        path.write_bytes(candidate)
        (self.root / "services/Dockerfile.migrations").write_bytes(candidate)
        self.reject("reviewed file changed: services/Dockerfile.migrations")

    def test_native_feature_context_excludes_only_two_acceptance_sources(self):
        self.docker_fixture()
        fixture = Path(__file__).parent / "fixtures/marty-ui-before-native-feature-migrations.dockerignore"
        previous = fixture.read_bytes()
        self.assertEqual(hashlib.sha256(previous).hexdigest(),
                         "37017e7ed1fffdd49e4e83c6213fb1c471768ae0377ca1c53bfe7877b6a986e5")
        candidate = previous
        extra = (
            (b"rust/crates/flow-acceptance/tests/support/flow_rendered_selection.rs\n",
             b"rust/crates/flow-acceptance/tests/support/managed_http_provider_tls.rs\n"),
            (b"rust/crates/selfhost-acceptance/tests/support/managed_postgres.rs\n",
             b"rust/crates/selfhost-acceptance/tests/support/feature_profile_database.rs\n"),
        )
        for anchor, addition in extra:
            self.assertEqual(candidate.count(anchor), 1)
            candidate = candidate.replace(anchor, anchor + addition)
        self.assertEqual(hashlib.sha256(candidate).hexdigest(),
                         "62ed72abfed63a091f115428e7dc1bd3cbcb621a9d13018b7f830cc476f42eba")
        path = self.root / "services/Dockerfile.migrations.dockerignore"
        for reviewed in (previous, candidate):
            path.write_bytes(reviewed)
            self.assertEqual([], self.findings())
        for changed in (candidate + b"!**/.cargo\n", candidate + b"!rust/**\n",
                        candidate.replace(extra[0][1], b"")):
            with self.subTest(digest=hashlib.sha256(changed).hexdigest()):
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile.migrations.dockerignore")
        path.write_bytes(candidate)
        (self.root / "services/Dockerfile.dockerignore").write_bytes(candidate)
        self.reject("reviewed file changed: services/Dockerfile.dockerignore")

    def test_reviewed_public_demo_context_is_accepted_without_replacing_old_context(self):
        self.docker_fixture()
        self.assertEqual([], self.findings())
        path = self.root / "services/Dockerfile.migrations.dockerignore"
        approved = (Path(__file__).parent / "fixtures/marty-ui-public-demo-migrations.dockerignore").read_bytes()
        self.assertEqual(hashlib.sha256(approved).hexdigest(), "49c4641b787b3fa7a1b57af9f39e588625b424da5945c92f3f4523894c9ddc2f")
        path.write_bytes(approved)
        self.assertEqual([], self.findings())
        for changed in (approved + b"\n", approved.replace(b"rust/crates/flow-acceptance/tests/public_demo_signing_live_kms.rs\n", b""), b"**\n"):
            with self.subTest(changed_digest=hashlib.sha256(changed).hexdigest()):
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile.migrations.dockerignore")

    def test_provider_neutral_service_image_removes_only_the_reviewed_binaries(self):
        self.docker_fixture()
        path = self.root / "services/Dockerfile"
        approved = (Path(__file__).parent / "fixtures/marty-ui-provider-neutral.Dockerfile").read_bytes()
        self.assertEqual(hashlib.sha256(approved).hexdigest(), "4274f3ef5c7661d11899aa0ed033d8c07b5daf6ca48164412aaca1eaaa1355dd")
        anchor = b"COPY --from=rust-service-builder /build/rust/target/release/marty-passport-beta-bureau /usr/local/bin/marty-passport-beta-bureau\n"
        removed = (b"COPY --from=rust-service-builder /build/rust/target/release/marty-canvas-sync-worker /usr/local/bin/marty-canvas-sync-worker\n"
                   b"COPY --from=rust-service-builder /build/rust/target/release/marty-canvas-sandbox /usr/local/bin/marty-canvas-sandbox\n")
        self.assertEqual(approved.count(anchor), 1)
        self.assertEqual(hashlib.sha256(approved.replace(anchor, removed + anchor)).hexdigest(),
                         "39a407063f7cbf89eb23c4d7121db3df69cfa826be1e2fb0e125733711e74362")
        self.assertEqual([], self.findings())  # Original approval remains valid.
        path.write_bytes(approved)
        self.assertEqual([], self.findings())
        for changed in (approved + b"\n", approved.replace(b"--mount=type=secret", b"--mount=type=bind")):
            with self.subTest(changed_digest=hashlib.sha256(changed).hexdigest()):
                self.assertNotEqual(changed, approved)
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile")

    def test_provider_neutral_contexts_are_exact_and_path_bound(self):
        self.docker_fixture()
        fixtures = {'services/Dockerfile': ('marty-ui-provider-neutral.Dockerfile', '4274f3ef5c7661d11899aa0ed033d8c07b5daf6ca48164412aaca1eaaa1355dd'), 'rust/services/Dockerfile.ci': ('marty-ui-provider-neutral-rust-services-Dockerfile.ci', '7321a858f3e09c472ccd22d91ccc82dbf189f382eb3cbe05fc3a4650b436e137'), 'services/Dockerfile.dockerignore': ('marty-ui-provider-neutral-services-Dockerfile.dockerignore', 'affab88b0b8ad5c1ce4afe516c53d8288cc6cb52eba123744527632a4fad232a'), 'services/Dockerfile.migrations.dockerignore': ('marty-ui-provider-neutral-services-Dockerfile.migrations.dockerignore', 'a4657728c1cf90026a14268e8bf447e17c3caed8eb6d1406dc1ef4a359291e88'), 'rust/services/Dockerfile.ci.dockerignore': ('marty-ui-provider-neutral-rust-services-Dockerfile.ci.dockerignore', 'd5e6ec358829182d6be892c41e87335e9b0dce5cde37b69d29f88adb1454d8cd')}
        for relative, (fixture, digest) in fixtures.items():
            with self.subTest(path=relative):
                approved = (Path(__file__).parent / "fixtures" / fixture).read_bytes()
                self.assertEqual(hashlib.sha256(approved).hexdigest(), digest)
                path = self.root / relative
                previous = path.read_bytes()
                path.write_bytes(approved)
                self.assertEqual([], self.findings())
                path.write_bytes(approved + b"\n")
                self.reject("reviewed file changed: " + relative)
                path.write_bytes(previous)
                # A hash admitted at one path cannot authorize another reader file.
                wrong = self.root / ("services/Dockerfile.migrations" if relative != "services/Dockerfile.migrations"
                                     else "services/Dockerfile")
                original_wrong = wrong.read_bytes()
                wrong.write_bytes(approved)
                self.reject("reviewed file changed: " + str(wrong.relative_to(self.root)).replace("\\", "/"))
                wrong.write_bytes(original_wrong)

    def test_provider_neutral_migration_image_removes_only_the_retired_seed(self):
        self.docker_fixture()
        path = self.root / "services/Dockerfile.migrations"
        approved = (Path(__file__).parent / "fixtures/marty-ui-provider-neutral-migration.Dockerfile").read_bytes()
        self.assertEqual(hashlib.sha256(approved).hexdigest(), "3e7aa6d6c89b2cd93966b1eafd94930102ec2c55390d52cbe6d96c77abe93b4c")
        vendor_build = b"    && cargo build --locked --release -p marty-demo-vendor-seed --bin marty-demo-vendor-seed\n"
        retired_build = b"    && cargo build --locked --release -p marty-canvas-demo-seed --bin marty-canvas-demo-seed\n"
        vendor_copy = b"COPY --from=rust-migration-builder /build/rust/target/release/marty-demo-vendor-seed /usr/local/bin/marty-demo-vendor-seed\n"
        retired_copy = b"COPY --from=rust-migration-builder /build/rust/target/release/marty-canvas-demo-seed /usr/local/bin/marty-canvas-demo-seed\n"
        self.assertEqual(approved.count(vendor_build), 1)
        self.assertEqual(approved.count(vendor_copy), 1)
        previous = approved.replace(vendor_build, vendor_build[:-1] + b" \\\n" + retired_build)
        previous = previous.replace(vendor_copy, vendor_copy + retired_copy)
        self.assertEqual(hashlib.sha256(previous).hexdigest(), "66cd05d2153f018cf1637a5f4a73864ff73ea01550ea06cc10d670a7df7bbb3d")
        self.assertEqual([], self.findings())
        path.write_bytes(approved)
        self.assertEqual([], self.findings())
        for changed in (approved + b"\n", approved.replace(b"--mount=type=secret", b"--mount=type=bind")):
            path.write_bytes(changed)
            self.reject("reviewed file changed: services/Dockerfile.migrations")

    def test_migration_recipe_digest_cannot_authorize_another_reader_file(self):
        self.docker_fixture()
        approved = (Path(__file__).parent / "fixtures/marty-ui-provider-neutral-migration.Dockerfile").read_bytes()
        (self.root / "services/Dockerfile").write_bytes(approved)
        self.reject("reviewed file changed: services/Dockerfile")

    def test_provider_neutral_digest_cannot_authorize_another_reader_file(self):
        self.docker_fixture()
        approved = (Path(__file__).parent / "fixtures/marty-ui-provider-neutral.Dockerfile").read_bytes()
        (self.root / "services/Dockerfile.migrations").write_bytes(approved)
        self.reject("reviewed file changed: services/Dockerfile.migrations")

    def test_public_demo_context_digest_cannot_authorize_another_reader_file(self):
        self.docker_fixture()
        approved = (Path(__file__).parent / "fixtures/marty-ui-public-demo-migrations.dockerignore").read_bytes()
        (self.root / "services/Dockerfile.dockerignore").write_bytes(approved)
        self.reject("reviewed file changed: services/Dockerfile.dockerignore")

    def codeql_fixture(self, fixture_index, job_name, condition):
        self.fixture = copy.deepcopy(FIXTURES[fixture_index])
        self.document = self.fixture["document"]
        self.job = self.document["jobs"][job_name]
        self.check = next(step for step in self.job["steps"] if " check" in step.get("run", ""))
        self.fetch = next(step for step in self.job["steps"] if " fetch" in step.get("run", ""))
        self.job["steps"] = [self.check, self.fetch]
        self.document["jobs"] = {"analyze": self.job}
        self.check["if"] = self.fetch["if"] = condition

    def test_actual_reviewed_step_patterns_from_all_six_consumers(self):
        self.assertEqual({f["repository"] for f in FIXTURES}, policy.REPOSITORIES)
        for fixture in FIXTURES:
            with self.subTest(repository=fixture["repository"], workflow=fixture["workflow"]):
                self.assertEqual([], self.findings(fixture["document"], fixture["repository"]))

    def test_future_application_name_requires_the_retained_repository_id(self):
        for fixture in FIXTURES:
            if fixture["repository"] != "ElevenID/marty-ui":
                continue
            with self.subTest(workflow=fixture["workflow"]):
                document = fixture["document"]
                self.assertEqual([], self.findings(
                    document, "ElevenID/application", repository_id="1140864197",
                ))
                for wrong_identity in (None, "", "1140864198"):
                    self.assertIn(
                        "future application reader requires the existing repository identity",
                        self.findings(document, "ElevenID/application", repository_id=wrong_identity),
                    )
                self.assertTrue(self.findings(
                    document, "AnotherOrg/application", repository_id="1140864197",
                ))

    def test_audit_reads_repository_identity_from_the_runner_context(self):
        self.docker_fixture()
        workflow = self.root / ".github/workflows/cd.yml"
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text(policy.yaml.safe_dump(self.document), encoding="utf-8")
        (self.root / "LICENSE").touch()
        with mock.patch.object(audit, "tracked_files", return_value=[workflow]):
            with mock.patch.dict(os.environ, {
                "GITHUB_REPOSITORY": "ElevenID/application",
                "GITHUB_REPOSITORY_ID": "1140864197",
            }):
                self.assertEqual([], audit.audit(self.root))
            with mock.patch.dict(os.environ, {
                "GITHUB_REPOSITORY": "ElevenID/application",
                "GITHUB_REPOSITORY_ID": "1140864198",
            }):
                self.assertIn(
                    "future application reader requires the existing repository identity: .github/workflows/cd.yml",
                    audit.audit(self.root),
                )

    def test_application_reader_keeps_reviewed_context_and_helper_checks(self):
        self.docker_fixture()
        repository = "ElevenID/application"
        parameters = {"repository": repository, "repository_id": "1140864197"}
        self.assertEqual([], self.findings(**parameters))
        self.job.setdefault("env", {})["GITHUB_REPOSITORY_ID"] = "1140864197"
        self.assertIn("workflow/job overrides trusted runner context", self.findings(**parameters))
        del self.job["env"]["GITHUB_REPOSITORY_ID"]
        (self.root / policy.HELPER).write_text("changed helper")
        self.assertIn("reviewed file changed: " + policy.HELPER, self.findings(**parameters))

    def test_rename_helper_digest_is_limited_to_core_and_application(self):
        helper = self.root / policy.HELPER
        updated = helper.read_bytes() + b"reviewed rename digest fixture"
        helper.write_bytes(updated)
        alternate = hashlib.sha256(updated).hexdigest()
        with mock.patch.object(policy, "APPLICATION_RENAME_HELPER_SHA256", alternate):
            for fixture in FIXTURES:
                repository, document = fixture["repository"], fixture["document"]
                with self.subTest(repository=repository, workflow=fixture["workflow"]):
                    if repository in {"ElevenID/marty-core", "ElevenID/marty-ui"}:
                        self.assertEqual([], self.findings(document, repository))
                        if repository == "ElevenID/marty-ui":
                            self.assertEqual([], self.findings(
                                document, "ElevenID/application", repository_id="1140864197",
                            ))
                    else:
                        self.assertIn("reviewed file changed: " + policy.HELPER,
                                      self.findings(document, repository))

    def test_core_target_scoped_fetch_requires_exact_helper_and_reviewed_lane(self):
        helper = self.root / policy.HELPER
        original = helper.read_bytes()
        candidate = original + b"reviewed host-only fetch fixture"
        digest = hashlib.sha256(candidate).hexdigest()
        document = copy.deepcopy(self.document)
        job = document["jobs"].pop("preflight")
        document["jobs"] = {"affected-tests": job}
        job["runs-on"] = "ubuntu-26.04"
        check, fetch = job["steps"]
        fetch["run"] = "python .github/scripts/private-forks.py fetch --target host-tuple"

        def findings(doc=document, repository="ElevenID/marty-core", workflow_path=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(doc, sort_keys=False),
                repository, workflow_path=workflow_path,
            )

        with mock.patch.object(policy, "CORE_HOST_FETCH_HELPER_SHA256", digest):
            self.assertIn("unreviewed target-scoped host fetch", findings())
            helper.write_bytes(candidate)
            self.assertEqual([], findings())
            for job_name in ("kms-role-graphs", "affected-tests", "platform-tests"):
                variant = copy.deepcopy(document)
                variant["jobs"] = {job_name: copy.deepcopy(job)}
                self.assertEqual([], findings(variant))
            for command in (
                "python .github/scripts/private-forks.py fetch --target x86_64-unknown-linux-musl",
                "python .github/scripts/private-forks.py fetch --target host-tuple --target host-tuple",
                "python .github/scripts/private-forks.py fetch --target host-tuple --manifest-path Cargo.toml",
                "python .github/scripts/private-forks.py update-core --target host-tuple",
                "python .github/scripts/private-forks.py fetch --target host-tuple\ntrue",
            ):
                with self.subTest(command=command):
                    variant = copy.deepcopy(document)
                    variant["jobs"]["affected-tests"]["steps"][1]["run"] = command
                    self.assertTrue(findings(variant))
            self.assertTrue(findings(workflow_path=".github/workflows/codeql.yml"))
            self.assertTrue(findings(repository="ElevenID/marty-ui"))
            for runner in ("windows-latest", "self-hosted"):
                variant = copy.deepcopy(document)
                variant["jobs"]["affected-tests"]["runs-on"] = runner
                self.assertTrue(findings(variant))
            variant = copy.deepcopy(document)
            variant["jobs"] = {"preflight": copy.deepcopy(job)}
            self.assertTrue(findings(variant))
            variant = copy.deepcopy(document)
            variant["jobs"]["affected-tests"]["steps"] = [fetch]
            self.assertIn("reader lacks a prior credential-free trust check that always covers its activation", findings(variant))
            variant = copy.deepcopy(document)
            variant["jobs"]["affected-tests"]["steps"][1]["env"]["OTHER_SECRET"] = "${{ secrets.OTHER_SECRET }}"
            self.assertTrue(findings(variant))
            helper.write_bytes(candidate + b"unreviewed change")
            self.assertTrue(findings())

    def test_core_affected_scoped_reader_requires_exact_offline_classifier_and_seed(self):
        candidate = (self.root / policy.HELPER).read_bytes() + b"scoped fetch fixture"
        (self.root / policy.HELPER).write_bytes(candidate)
        scope = self.root / policy.CORE_AFFECTED_SCOPE_PATH
        scope.parent.mkdir(parents=True, exist_ok=True)
        scope.write_bytes(b"scope fixture")
        seed = self.root / policy.CORE_PUBLIC_PKI_SEED
        seed.write_bytes(b"seed fixture")
        job = copy.deepcopy(self.job)
        job["runs-on"] = "ubuntu-26.04"
        job["strategy"] = {"matrix": {"check": ["workspace", "security-and-benchmarks"]}}
        check, fetch = job["steps"]
        fetch.update({"if": policy.CORE_AFFECTED_FETCH,
                      "run": "python " + policy.HELPER + " fetch --target host-tuple"})
        job["steps"] = [
            check,
            {"uses": "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4",
             "with": {"toolchain": "1.97.1"}},
            copy.deepcopy(policy.CORE_AFFECTED_SCOPE_STEP),
            copy.deepcopy(policy.CORE_AFFECTED_SEED_STEP),
            fetch,
        ]
        document = {"on": {"pull_request": {}}, "jobs": {"affected-tests": job}}

        def findings(doc=document, repository="ElevenID/marty-core", workflow_path=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(doc, sort_keys=False),
                repository, workflow_path=workflow_path,
            )

        with mock.patch.multiple(
            policy, CORE_HOST_FETCH_HELPER_SHA256=hashlib.sha256(candidate).hexdigest(),
            CORE_AFFECTED_SCOPE_SHA256=hashlib.sha256(scope.read_bytes()).hexdigest(),
            CORE_PUBLIC_PKI_SEED_SHA256=hashlib.sha256(seed.read_bytes()).hexdigest(),
        ):
            self.assertEqual([], findings())
            self.assertTrue(findings(repository="ElevenID/marty-ui"))
            self.assertTrue(findings(workflow_path=".github/workflows/release.yml"))
            for index, field, value in (
                (2, "run", "echo skipped"),
                (2, "if", "false"),
                (3, "if", policy.FLAG),
                (4, "if", policy.CORE_AFFECTED_FETCH + " || true"),
                (4, "run", "python " + policy.HELPER + " fetch --target wasm32-unknown-unknown"),
            ):
                wrong = copy.deepcopy(document)
                wrong["jobs"]["affected-tests"]["steps"][index][field] = value
                self.assertTrue(findings(wrong))
            scope.write_bytes(b"changed scope")
            self.assertTrue(findings())

    def test_core_additional_target_fetches_require_exact_lanes_and_manifests(self):
        helper = self.root / policy.HELPER
        candidate = helper.read_bytes() + b"reviewed canonical target fetch fixture"
        digest = hashlib.sha256(candidate).hexdigest()
        original_doc = copy.deepcopy(self.document)
        template = original_doc["jobs"]["preflight"]
        prefix = "python .github/scripts/private-forks.py fetch"
        cases = {
            "feature-matrix": (" --target host-tuple", {"shard": ["crates", "protocols", "verification"]}),
            "feature-combinations": (" --target host-tuple", None),
            "rust-lint-compat": (" --manifest-path Cargo.toml --manifest-path examples/offline-chain-headless/Cargo.toml --target host-tuple", {"check": ["workspace", "trust-lists"]}),
            "wasm-tests": (" --target host-tuple --target wasm32-unknown-unknown", None),
            "oid4vci-wasm-security": (" --target host-tuple --target wasm32-unknown-unknown", None),
            "crypto-wasm-security": (" --target host-tuple --target wasm32-unknown-unknown", None),
        }

        def findings(doc, repo="ElevenID/marty-core", workflow=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(doc, sort_keys=False),
                repo, workflow_path=workflow,
            )

        with mock.patch.object(policy, "CORE_HOST_FETCH_HELPER_SHA256", digest):
            helper.write_bytes(candidate)
            for name, (suffix, matrix) in cases.items():
                with self.subTest(job=name):
                    job = copy.deepcopy(template)
                    job["runs-on"] = "ubuntu-26.04"
                    if matrix is not None:
                        job["strategy"] = {"matrix": matrix}
                    job["steps"][1]["run"] = prefix + suffix
                    doc = {"on": {"pull_request": {}}, "jobs": {name: job}}
                    self.assertEqual([], findings(doc))
                    self.assertTrue(findings(doc, workflow=".github/workflows/release.yml"))
                    self.assertTrue(findings(doc, repo="ElevenID/marty-verifier"))
                    for command in (
                        prefix + suffix + " --target aarch64-unknown-linux-gnu",
                        prefix + suffix + "\ntrue",
                        prefix + suffix.replace("host-tuple", "x86_64-unknown-linux-musl"),
                    ):
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][1]["run"] = command
                        self.assertTrue(findings(wrong))
                    if "wasm32" in suffix:
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][1]["run"] = prefix + " --target wasm32-unknown-unknown"
                        self.assertTrue(findings(wrong))
                    if name == "rust-lint-compat":
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][1]["run"] = prefix + " --target host-tuple"
                        self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(doc)
                    wrong["jobs"][name]["strategy"] = {"matrix": {"extra": ["other"]}}
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(doc)
                    wrong["jobs"][name]["runs-on"] = "self-hosted"
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(doc)
                    del wrong["jobs"][name]["steps"][0]
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(doc)
                    wrong["jobs"][name]["steps"][1]["env"]["OTHER_SECRET"] = "${{ secrets.OTHER_SECRET }}"
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(doc)
                    wrong["jobs"] = {"security": wrong["jobs"].pop(name)}
                    self.assertTrue(findings(wrong))
            helper.write_bytes(candidate + b"unreviewed")
            self.assertTrue(findings(doc))

    def test_verifier_scoped_native_fetch_is_bound_to_classifier_and_exact_targets(self):
        document = copy.deepcopy(FIXTURES[5]["document"])
        job = document["jobs"]["test-rust"]
        job["runs-on"] = "ubuntu-26.04"
        job["strategy"] = {"matrix": {"task": ["tests", "clippy", "portable"]}}
        check, previous_fetch = job["steps"]
        # The pre-existing credential-free trust check remains broader.
        classifier = copy.deepcopy(policy.VERIFIER_SCOPE_STEP)
        job["steps"] = [classifier, check]
        for condition, command in policy.VERIFIER_FETCHES.items():
            fetch = copy.deepcopy(previous_fetch)
            fetch.update({"if": condition, "run": command})
            job["steps"].append(fetch)
        helper = self.root / policy.HELPER
        original_helper = helper.read_bytes()
        candidate = original_helper + b"canonical scoped helper fixture"
        helper.write_bytes(candidate)
        digest = hashlib.sha256(candidate).hexdigest()
        scope = self.root / policy.VERIFIER_SCOPE_PATH
        scope.parent.mkdir(parents=True, exist_ok=True)
        scope.write_bytes(b"reviewed diff classifier")
        scope_digest = hashlib.sha256(scope.read_bytes()).hexdigest()

        def findings(doc=document, repository="ElevenID/marty-verifier", workflow_path=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(doc, sort_keys=False),
                repository, workflow_path=workflow_path,
            )

        with mock.patch.multiple(policy, CORE_HOST_FETCH_HELPER_SHA256=digest,
                                 VERIFIER_SCOPE_SHA256=scope_digest):
            self.assertEqual([], findings())
            scoped = copy.deepcopy(document)
            scoped["jobs"]["test-rust"]["steps"][1]["if"] = policy.VERIFIER_MATRIX_TRUST
            self.assertEqual([], findings(scoped))

            audit_job = copy.deepcopy(job)
            audit_job.pop("strategy")
            audit_check = copy.deepcopy(check)
            audit_check["if"] = policy.VERIFIER_AUDIT_TRUST
            audit_fetch = copy.deepcopy(previous_fetch)
            audit_fetch.update({"if": policy.VERIFIER_AUDIT_TRUST, "run": policy.VERIFIER_FETCH_COMMAND})
            audit_job["steps"] = [copy.deepcopy(classifier), audit_check, audit_fetch]
            scoped["jobs"]["security"] = audit_job
            self.assertEqual([], findings(scoped))
            for mutation in ("scope", "check", "fetch", "runner", "job"):
                wrong = copy.deepcopy(scoped)
                audit = wrong["jobs"]["security"]
                if mutation == "scope":
                    audit["steps"][0]["run"] = "python3 other.py"
                elif mutation == "check":
                    audit["steps"][1]["if"] = policy.VERIFIER_MATRIX_TRUST
                elif mutation == "fetch":
                    audit["steps"][2]["if"] += " || true"
                elif mutation == "runner":
                    audit["runs-on"] = "self-hosted"
                else:
                    wrong["jobs"]["other"] = wrong["jobs"].pop("security")
                self.assertTrue(findings(wrong))
            self.assertTrue(findings(scoped, workflow_path=".github/workflows/release-stable.yml"))
            for repo, workflow in (("ElevenID/marty-ui", ".github/workflows/ci.yml"),
                                   ("ElevenID/marty-verifier", ".github/workflows/release-stable.yml")):
                self.assertTrue(findings(repository=repo, workflow_path=workflow))
            wrong = copy.deepcopy(document)
            wrong["jobs"]["security"] = wrong["jobs"].pop("test-rust")
            self.assertTrue(findings(wrong))
            for field, value in (
                ("runs-on", "self-hosted"),
                ("strategy", {"matrix": {"task": ["tests", "clippy", "portable", "other"]}}),
            ):
                wrong = copy.deepcopy(document)
                wrong["jobs"]["test-rust"][field] = value
                self.assertTrue(findings(wrong))
            for index in (2, 3, 4):
                for suffix in (" --target aarch64-unknown-linux-gnu", "\ntrue"):
                    wrong = copy.deepcopy(document)
                    wrong["jobs"]["test-rust"]["steps"][index]["run"] += suffix
                    self.assertTrue(findings(wrong))
                wrong = copy.deepcopy(document)
                wrong["jobs"]["test-rust"]["steps"][index]["if"] += " || true"
                self.assertTrue(findings(wrong))
                wrong = copy.deepcopy(document)
                wrong["jobs"]["test-rust"]["steps"][index]["env"]["OTHER_SECRET"] = "${{ secrets.OTHER_SECRET }}"
                self.assertTrue(findings(wrong))
            for wrong_classifier in (
                {**classifier, "run": "python3 other.py"},
                {**classifier, "if": "false"},
                {**classifier, "env": {**classifier["env"], "BASE_SHA": "other"}},
            ):
                wrong = copy.deepcopy(document)
                wrong["jobs"]["test-rust"]["steps"][0] = wrong_classifier
                self.assertTrue(findings(wrong))
            for removed in (0, 1):
                wrong = copy.deepcopy(document)
                del wrong["jobs"]["test-rust"]["steps"][removed]
                self.assertTrue(findings(wrong))
            scope.write_bytes(b"tampered scope classifier")
            self.assertTrue(findings())
            scope.write_bytes(b"reviewed diff classifier")
            helper.write_bytes(original_helper)
            self.assertTrue(findings())
            helper.write_bytes(candidate + b"unreviewed")
            self.assertTrue(findings())

    def test_credentials_scoped_fetches_require_exact_classifier_helper_and_lanes(self):
        template = FIXTURES[8]["document"]["jobs"]["preflight"]
        helper = self.root / policy.HELPER
        original_helper = helper.read_bytes()
        canonical = original_helper + b"reviewed target helper fixture"
        helper.write_bytes(canonical)
        scope = self.root / policy.CREDENTIALS_SCOPE_PATH
        scope.parent.mkdir(parents=True, exist_ok=True)
        original_scope = b"reviewed Credentials scope classifier"
        scope.write_bytes(original_scope)

        def findings(document, repository="ElevenID/marty-credentials",
                     workflow_path=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(document, sort_keys=False),
                repository, workflow_path=workflow_path,
            )

        with mock.patch.multiple(
            policy,
            CORE_HOST_FETCH_HELPER_SHA256=hashlib.sha256(canonical).hexdigest(),
            CREDENTIALS_SCOPE_SHA256=hashlib.sha256(original_scope).hexdigest(),
        ):
            for name, (condition, commands) in policy.CREDENTIALS_SCOPED_FETCHES.items():
                for command in sorted(commands):
                    with self.subTest(job=name, command=command):
                        job = copy.deepcopy(template)
                        job["runs-on"] = "ubuntu-26.04"
                        if name == "test-rust":
                            job["runs-on"] = "${{ matrix.os }}"
                            job["strategy"] = {"matrix": {
                                "os": ["ubuntu-26.04"], "task": ["tests", "clippy"],
                            }}
                        check, fetch = job["steps"]
                        fetch.update({"if": condition, "run": command})
                        job["steps"] = [copy.deepcopy(policy.CREDENTIALS_SCOPE_STEP), check, fetch]
                        doc = {"on": {"pull_request": {}}, "jobs": {name: job}}
                        self.assertEqual([], findings(doc))
                        self.assertTrue(findings(doc, repository="ElevenID/marty-verifier"))
                        self.assertTrue(findings(doc, workflow_path=".github/workflows/release.yml"))

                        wrong = copy.deepcopy(doc)
                        wrong["jobs"] = {"security": wrong["jobs"].pop(name)}
                        self.assertTrue(findings(wrong))
                        for suffix in (" --target aarch64-unknown-linux-gnu", "\ntrue"):
                            wrong = copy.deepcopy(doc)
                            wrong["jobs"][name]["steps"][2]["run"] += suffix
                            self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][2]["if"] += " || true"
                        self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][2]["env"]["OTHER_SECRET"] = "${{ secrets.OTHER_SECRET }}"
                        self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["steps"][2]["run"] = command.replace(
                            "Cargo.toml", "other/Cargo.toml"
                        )
                        self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["runs-on"] = "self-hosted"
                        self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(doc)
                        wrong["jobs"][name]["strategy"] = {"matrix": {"task": ["other"]}}
                        self.assertTrue(findings(wrong))
                        for index in (0, 1):
                            wrong = copy.deepcopy(doc)
                            del wrong["jobs"][name]["steps"][index]
                            self.assertTrue(findings(wrong))
                        for field, value in (
                            ("if", "false"),
                            ("run", "python3 scripts/other.py"),
                            ("env", {"BASE_SHA": "wrong"}),
                        ):
                            wrong = copy.deepcopy(doc)
                            wrong["jobs"][name]["steps"][0][field] = value
                            self.assertTrue(findings(wrong))
                        helper.write_bytes(original_helper)
                        self.assertTrue(findings(doc))
                        helper.write_bytes(canonical)
                        scope.write_bytes(b"changed classifier")
                        self.assertTrue(findings(doc))
                        scope.write_bytes(original_scope)

    def test_application_target_scoped_fetch_is_bound_to_exact_lanes_and_matrix(self):
        helper = self.root / policy.HELPER
        candidate = helper.read_bytes() + b"reviewed canonical target fetch fixture"
        digest = hashlib.sha256(candidate).hexdigest()
        jobs = {
            "test-rust-feature-probe": ".github/feature-regression/rust-probe/Cargo.toml",
            "test-openbao-didcomm-plugin": "rust/Cargo.toml",
            "test-rust-services": "rust/Cargo.toml",
            "test-rust-service-images": "rust/Cargo.toml",
            "test-native-operator": "rust/Cargo.toml",
        }

        def findings(doc, repository="ElevenID/marty-ui", workflow_path=".github/workflows/ci.yml"):
            return policy.workflow_secret_findings(
                self.root, policy.yaml.safe_dump(doc, sort_keys=False),
                repository, workflow_path=workflow_path,
            )

        with mock.patch.object(policy, "CORE_HOST_FETCH_HELPER_SHA256", digest):
            for name, manifest in jobs.items():
                with self.subTest(job=name):
                    job = copy.deepcopy(self.job)
                    job["runs-on"] = "ubuntu-26.04"
                    job["steps"][0]["run"] = 'python3 ".github/scripts/private-forks.py" check'
                    fetch = job["steps"][1]
                    fetch["run"] = f'python3 ".github/scripts/private-forks.py" fetch --manifest-path "{manifest}" --target host-tuple'
                    if name == "test-native-operator":
                        fetch["run"] += " --target x86_64-unknown-linux-musl"
                        job["runs-on"] = "${{ matrix.runner }}"
                        job["strategy"] = {"matrix": {"include": [{
                            "runner": "ubuntu-26.04", "arch": "amd64",
                            "timeout_minutes": 30, "target": "x86_64-unknown-linux-musl",
                            "elf_machine": "Advanced Micro Devices X86-64",
                        }]}}
                    document = {"on": {"pull_request": {}}, "jobs": {name: job}}
                    original = helper.read_bytes()
                    self.assertIn("unreviewed target-scoped host fetch", findings(document))
                    helper.write_bytes(candidate)
                    self.assertEqual([], findings(document))
                    self.assertTrue(findings(document, repository="ElevenID/marty-credentials"))
                    self.assertTrue(findings(document, workflow_path=".github/workflows/release.yml"))
                    wrong = copy.deepcopy(document)
                    wrong["jobs"] = {"rust-supply-chain": copy.deepcopy(job)}
                    self.assertTrue(findings(wrong))
                    for suffix in (" --target aarch64-unknown-linux-gnu", " --manifest-path Cargo.toml", "\ntrue"):
                        wrong = copy.deepcopy(document)
                        wrong["jobs"][name]["steps"][1]["run"] += suffix
                        self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(document)
                    wrong["jobs"][name]["steps"][1]["run"] = fetch["run"].replace(manifest, "other/Cargo.toml")
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(document)
                    wrong["jobs"][name]["runs-on"] = "self-hosted"
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(document)
                    wrong["jobs"][name]["steps"] = [fetch]
                    self.assertTrue(findings(wrong))
                    wrong = copy.deepcopy(document)
                    wrong["jobs"][name]["steps"][1]["env"]["OTHER_SECRET"] = "${{ secrets.OTHER_SECRET }}"
                    self.assertTrue(findings(wrong))
                    if name == "test-native-operator":
                        wrong = copy.deepcopy(document)
                        wrong["jobs"][name]["strategy"]["matrix"]["include"][0]["target"] = "aarch64-unknown-linux-musl"
                        self.assertTrue(findings(wrong))
                        wrong = copy.deepcopy(document)
                        wrong["jobs"][name]["strategy"]["matrix"]["include"].append({"runner": "ubuntu-26.04", "target": "aarch64-unknown-linux-musl"})
                        self.assertTrue(findings(wrong))
                    helper.write_bytes(candidate + b"unreviewed change")
                    self.assertTrue(findings(document))
                    helper.write_bytes(original)

    def test_new_consumer_digest_cannot_change_the_original_consumer_boundary(self):
        helper = self.root / policy.HELPER
        original = helper.read_text()
        extended = original + "reviewed six-consumer allowlist\n"
        digest = hashlib.sha256(extended.encode()).hexdigest()
        helper.write_bytes(extended.encode())
        for repository in policy.ADDITIONAL_HELPER_SHA256:
            policy.ADDITIONAL_HELPER_SHA256[repository] = digest
        for fixture in FIXTURES:
            findings = self.findings(fixture["document"], fixture["repository"])
            if fixture["repository"] in policy.ADDITIONAL_HELPER_SHA256:
                self.assertEqual(findings, [])
            else:
                self.assertIn("reviewed file changed", "\n".join(findings))
        helper.write_text(original)
        for fixture in FIXTURES:
            findings = self.findings(fixture["document"], fixture["repository"])
            if fixture["repository"] in policy.ADDITIONAL_HELPER_SHA256:
                self.assertIn("reviewed file changed", "\n".join(findings))
            else:
                self.assertEqual(findings, [])

    def test_reviewed_wallet_context_is_exact_and_preserves_previous_approval(self):
        self.docker_fixture()
        path = self.root / "services/Dockerfile.migrations.dockerignore"
        previous = (Path(__file__).parent / "fixtures/marty-ui-public-demo-migrations.dockerignore").read_bytes()
        approved = (Path(__file__).parent / "fixtures/marty-ui-wallet-issuer-migrations.dockerignore").read_bytes()
        self.assertEqual(hashlib.sha256(approved).hexdigest(), "34b5595a059971b3f88aec033e2a421149ebfaf5219440914ec0212b526b19ee")
        anchor = b"rust/crates/service-acceptance/tests/holder_remote_live_kms.rs\n"
        added = (b"rust/crates/service-acceptance/tests/support/holder_issuer_authority.rs\n"
                 b"rust/crates/service-acceptance/tests/support/holder_native_receipt.rs\n")
        self.assertEqual(previous.count(anchor), 1)
        self.assertEqual(approved, previous.replace(anchor, anchor + added))
        self.assertEqual([], self.findings())
        for content in (previous, approved):
            path.write_bytes(content)
            self.assertEqual([], self.findings())
        for changed in (
            approved + b"\n",
            approved.replace(b"rust/crates/service-acceptance/tests/support/holder_native_receipt.rs\n", b""),
            approved.replace(b"rust/crates/service-acceptance/tests/support/holder_native_receipt.rs", b"rust/services/issuance/src/lib.rs"),
            b"**\n",
        ):
            with self.subTest(changed_digest=hashlib.sha256(changed).hexdigest()):
                path.write_bytes(changed)
                self.reject("reviewed file changed: services/Dockerfile.migrations.dockerignore")
        path.write_bytes(approved)
        (self.root / "services/Dockerfile.dockerignore").write_bytes(approved)
        self.reject("reviewed file changed: services/Dockerfile.dockerignore")

    def test_new_consumers_cannot_use_other_helper_paths_or_compile_with_the_reader(self):
        for fixture in FIXTURES:
            if fixture["repository"] not in policy.ADDITIONAL_HELPER_SHA256:
                continue
            for command in (
                "python other/private-forks.py fetch --manifest-path rust/Cargo.toml",
                "cargo test --locked --manifest-path rust/Cargo.toml",
            ):
                document = copy.deepcopy(fixture["document"])
                job = next(iter(document["jobs"].values()))
                job["steps"][-1]["run"] = command
                self.assertTrue(self.findings(document, fixture["repository"]))

    def test_codeql_conditions_accept_matching_or_broader_reviewed_check(self):
        for case in CODEQL_CASES:
            for check_condition in (case[2], policy.FLAG):
                with self.subTest(condition=case[2], check=check_condition):
                    self.codeql_fixture(*case)
                    self.check["if"] = check_condition
                    self.assertEqual([], self.findings())

    def test_codeql_conditions_do_not_admit_unreviewed_predicates(self):
        for case in CODEQL_CASES:
            condition = case[2]
            variants = (
                condition + " || true",
                condition.replace(policy.FLAG, "vars.PRIVATE_FORKS_ENABLED != 'true'"),
                condition.replace("matrix.language == 'rust'", "matrix.language == 'python'")
                if case[0] == 0 else condition.replace("steps.scope.outputs.analyze == 'true'", "steps.scope.outputs.analyze != 'true'"),
                condition.replace("matrix.language == 'rust'", "matrix.language != 'rust'")
                if case[0] == 0 else condition.replace("steps.test_only.outputs.skip != 'true'", "steps.test_only.outputs.skip == 'true'"),
                condition + " && github.actor == 'trusted'",
            )
            for activation in variants:
                with self.subTest(condition=condition, activation=activation):
                    self.codeql_fixture(*case)
                    self.fetch["if"] = activation
                    self.reject("unreviewed activation condition")

    def test_codeql_conditions_still_require_a_covering_prior_check(self):
        for index, case in enumerate(CODEQL_CASES):
            with self.subTest(condition=case[2]):
                self.codeql_fixture(*case)
                self.check["if"] = CODEQL_CASES[1 - index][2]
                self.reject("lacks a prior credential-free trust check")
                self.check["if"] = case[2]
                self.job["steps"] = [self.fetch, self.check]
                self.reject("lacks a prior credential-free trust check")

    def test_codeql_conditions_do_not_allow_reader_in_analysis(self):
        for case in CODEQL_CASES:
            with self.subTest(condition=case[2]):
                self.codeql_fixture(*case)
                self.fetch["run"] = "codeql database analyze database queries"
                self.reject("reader is not used by the reviewed fetch helper")

    def test_secret_in_compile_or_test_is_rejected(self):
        for command in ("cargo test --locked", "cargo build --locked", "python tests.py"):
            with self.subTest(command=command):
                self.fetch["run"] = command
                self.assertTrue(self.findings())

    def test_shell_suffix_cannot_run_after_fetch_with_reader(self):
        self.fetch["run"] += "\ncargo test --locked"
        self.reject("invalid fetch arguments")

    def test_missing_or_reordered_trust_check_is_rejected(self):
        self.job["steps"] = [self.fetch, self.check]
        self.reject("lacks a prior credential-free trust check")
        self.job["steps"] = [self.fetch]
        self.reject("lacks a prior credential-free trust check")

    def test_conditional_away_or_narrower_trust_check_is_rejected(self):
        self.check["if"] = "false"
        self.reject("unreviewed condition")
        self.check["if"] = policy.NATIVE
        self.reject("lacks a prior credential-free trust check")

    def test_ignored_trust_failure_is_rejected(self):
        self.check["continue-on-error"] = True
        self.reject("ignores failure")

    def test_reader_cannot_bypass_failed_prior_steps(self):
        for status in ("always()", "failure()", "success() || failure()"):
            with self.subTest(status=status):
                self.fetch["if"] = status + " && " + policy.FLAG
                self.reject("overrides normal success ordering")

    def test_trust_check_receives_no_reader(self):
        self.check["env"] = {policy.TOKEN: policy.DIRECT}
        self.assertTrue(self.findings())

    def test_arbitrary_trust_command_tail_is_rejected(self):
        self.check["run"] += "\ntrue"
        self.assertTrue(self.findings())

    def test_other_secrets_remain_prohibited_in_pr_workflows(self):
        for expression in ("${{ secrets.OTHER_SECRET }}", "${{ secrets['OTHER_SECRET'] }}", "${{ toJSON(secrets) }}", "${{ true && secrets.OTHER_SECRET || '' }}"):
            with self.subTest(expression=expression):
                self.fetch["env"] = {"OTHER_SECRET": expression}
                self.reject("repository secret is outside the reviewed source-fetch step")
        self.document["jobs"] = {"test": {"steps": [self.fetch]}}
        self.reject("fork workflow references repository secrets")

    def test_unknown_repository_is_rejected(self):
        self.assertIn("not approved", "\n".join(self.findings(repository="Someone/marty-core")))

    def test_global_or_job_reader_binding_is_rejected_even_without_secret_syntax(self):
        for scope in (self.document, self.job):
            with self.subTest(scope=scope is self.job):
                scope["env"] = {policy.TOKEN: "${{ vars.reader }}"}
                self.reject("workflow/job environment variable")
                scope.pop("env")

    def test_trusted_runner_context_cannot_be_overridden(self):
        for scope in (self.document, self.job, self.check, self.fetch):
            saved = copy.deepcopy(scope.get("env"))
            scope.setdefault("env", {})["GITHUB_EVENT_PATH"] = "fake-event.json"
            self.assertTrue(self.findings())
            if saved is None:
                scope.pop("env")
            else:
                scope["env"] = saved

    def test_missing_changed_or_symlinked_helper_is_rejected(self):
        path = self.root / policy.HELPER
        path.write_text("changed runtime event/host/path policy\n")
        self.reject("reviewed file changed")
        path.unlink()
        self.reject("reviewed file missing")
        path.symlink_to(self.root / "LICENSE")
        self.reject("reviewed file missing")

    def test_helper_host_path_or_external_dependabot_rule_change_requires_review(self):
        path = self.root / policy.HELPER
        original = path.read_text()
        for mutation in ("allow github.example", "allow another/repo", "allow external PR", "allow Dependabot"):
            with self.subTest(mutation=mutation):
                path.write_text(original + mutation)
                self.reject("reviewed file changed")

    def test_arbitrary_manifest_host_path_or_shell_is_rejected(self):
        for path in ("https://github.example/repo/Cargo.toml", "../../Cargo.toml", "Cargo.toml;echo", "$(whoami)/Cargo.toml"):
            with self.subTest(path=path):
                self.fetch["run"] = "python .github/scripts/private-forks.py fetch --manifest-path " + path
                self.assertTrue(self.findings())

    def test_unsupported_event_and_pull_request_target_are_rejected(self):
        for event in ("workflow_run", "pull_request_target", "issue_comment"):
            self.document["on"] = {event: {}}
            self.reject("unsupported workflow event")

    def test_reader_in_non_step_scope_is_rejected(self):
        self.document["name"] = policy.DIRECT
        self.reject("outside the reviewed source-fetch step")

    def test_non_pr_unrelated_existing_secrets_are_unchanged(self):
        document = {"on": {"workflow_dispatch": {}}, "jobs": {"release": {"env": {"API_TOKEN": "${{ secrets.API_TOKEN }}"}}}}
        self.assertEqual([], self.findings(document))

    def test_duplicate_yaml_mapping_is_rejected(self):
        result = policy.workflow_secret_findings(self.root, "on: [pull_request]\non: [push]\njobs: {}\n", self.fixture["repository"])
        self.assertIn("duplicate", "\n".join(result))

    def test_malformed_yaml_diagnostic_does_not_return_source_content(self):
        source = "on: [pull_request]\nname: [DIAGNOSTIC_SENTINEL_VALUE\n"
        result = policy.workflow_secret_findings(self.root, source, self.fixture["repository"])
        self.assertEqual(["workflow YAML could not be parsed"], result)
        self.assertNotIn("DIAGNOSTIC_SENTINEL_VALUE", str(result))

    def test_cli_rejects_tree_without_logging_finding_content(self):
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(audit, "audit", return_value=["rejected: DIAGNOSTIC_SENTINEL_VALUE"]), \
                mock.patch.object(sys, "argv", ["audit.py", "--repo-root", str(self.root)]), \
                redirect_stdout(output), redirect_stderr(errors):
            self.assertEqual(1, audit.main())
        self.assertEqual("Open-source policy audit failed. Repository policy validation rejected the current tree.\n", output.getvalue())
        self.assertEqual("", errors.getvalue())

    def test_docker_argument_instead_of_secret_mount_is_rejected(self):
        self.docker_fixture()
        self.fetch["with"]["build-args"] += "\nPRIVATE_FORKS_READ_TOKEN=${{ secrets.PRIVATE_FORKS_READ_TOKEN }}"
        self.assertTrue(self.findings())

    def test_conflicting_private_mode_argument_is_rejected(self):
        self.docker_fixture()
        self.fetch["with"]["build-args"] += "\nPRIVATE_FORKS_ENABLED=false"
        self.reject("one argument matching reader activation")

    def test_docker_secret_mount_cannot_be_removed_or_rebound(self):
        self.docker_fixture()
        self.fetch["with"]["secret-envs"] = "compile_token=PRIVATE_FORKS_READ_TOKEN"
        self.reject("missing dedicated fetch secret")

    def test_docker_recipe_change_requires_review(self):
        self.docker_fixture()
        (self.root / "services/Dockerfile").write_text("RUN --mount=type=secret,id=private_forks_read_token cargo test\n")
        self.reject("reviewed file changed")

    def test_oid4vcgo_worker_recipe_requires_exact_context_and_installer(self):
        self.docker_fixture()
        recipe = "rust/services/Dockerfile.ci"
        context = "rust/services/Dockerfile.ci.dockerignore"
        installer = "scripts/install-oid4vcgo-go-toolchain.sh"
        inputs = {
            recipe: b"# reviewed independent Go worker stage\n",
            context: b"# reviewed worker-only context leaves\n",
            installer: b"#!/bin/sh\n# checksum-pinned public compiler\n",
        }
        digests = {path: hashlib.sha256(data).hexdigest() for path, data in inputs.items()}
        for name, data in inputs.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        alternates = dict(policy.DOCKER_FILE_ALTERNATES)
        for path in (recipe, context):
            alternates[path] = (*alternates.get(path, ()), digests[path])
        with mock.patch.multiple(
            policy,
            DOCKER_FILE_ALTERNATES=alternates,
            OID4VCGO_WORKER_CI_RECIPE_SHA256=digests[recipe],
            OID4VCGO_WORKER_CI_CONTEXT_SHA256=digests[context],
            OID4VCGO_WORKER_INSTALLER_SHA256=digests[installer],
        ):
            self.assertEqual([], self.findings())
            for name in (installer, context, recipe):
                path = self.root / name
                path.write_bytes(inputs[name] + b"# changed\n")
                self.reject("reviewed file changed: " + name)
                path.write_bytes(inputs[name])

    def test_docker_cache_or_build_record_exports_are_rejected(self):
        self.docker_fixture()
        for key in ("cache-from", "cache-to"):
            previous = self.fetch["with"].get(key)
            self.fetch["with"][key] = "type=gha,mode=max"
            self.reject("cache export/import is prohibited")
            if previous is None:
                self.fetch["with"].pop(key)
            else:
                self.fetch["with"][key] = previous
        self.fetch["env"]["DOCKER_BUILD_RECORD_UPLOAD"] = "true"
        self.reject("records must not be exported")

    def test_intermediate_docker_target_is_rejected(self):
        self.docker_fixture()
        self.fetch["with"]["target"] = "rust-service-builder"
        self.reject("intermediate source stage")

    def test_selfhost_pr_target_requires_exact_local_only_step(self):
        self.docker_fixture()
        file = self.root / "services/Dockerfile"
        recipe = hashlib.sha256(file.read_bytes()).hexdigest()
        script = self.root / policy.SELFHOST_PR_SCRIPT
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_bytes(b"#!/bin/sh\n")
        script_hash = hashlib.sha256(script.read_bytes()).hexdigest()
        self.fetch.update(id="public_selfhost_image", **{"if": "matrix.lane == 'selfhost'"})
        self.fetch["with"].update(
            target=policy.SELFHOST_PR_TARGET, load="true", push="false",
            tags="marty-selfhost-public:contract",
        )
        self.fetch["with"].pop("cache-to", None)
        self.fetch["with"].pop("outputs", None)
        with mock.patch.object(policy, "SELFHOST_PR_RECIPE_SHA256", recipe), mock.patch.object(
            policy, "SELFHOST_PR_SCRIPT_SHA256", script_hash
        ):
            def check(step=None, workflow_path=".github/workflows/ci.yml"):
                return policy.docker_fetch(
                    self.root, self.fetch if step is None else step, self.job, "ElevenID/marty-ui",
                    workflow_path=workflow_path,
                )

            self.assertEqual((policy.HELPER, policy.FLAG), check())
            fallback = copy.deepcopy(self.fetch)
            fallback["if"] = "matrix.lane == 'selfhost' && steps.selfhost_service_build_input.outputs.donor == ''"
            self.assertEqual((policy.HELPER, policy.FLAG), check(fallback))
            fallback["if"] = "matrix.lane == 'selfhost' || steps.selfhost_service_build_input.outputs.donor == ''"
            with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                check(fallback)
            for key, value in (
                ("push", "true"), ("load", "false"), ("outputs", "type=local,dest=out"),
                ("cache-to", "type=gha,scope=unreviewed"), ("tags", "other:latest"),
            ):
                with self.subTest(key=key):
                    changed = copy.deepcopy(self.fetch)
                    changed["with"][key] = value
                    with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                        check(changed)
            with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                check(workflow_path=".github/workflows/cd.yml")
            script.write_bytes(b"#!/bin/sh\nexit 1\n")
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()

    def test_shared_cold_pr_export_requires_the_reviewed_local_scope(self):
        self.docker_fixture()
        file = self.root / "services/Dockerfile"
        recipe = hashlib.sha256(file.read_bytes()).hexdigest()
        script = self.root / policy.SELFHOST_PR_SCRIPT
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_bytes(b"#!/bin/sh\n")
        script_hash = hashlib.sha256(script.read_bytes()).hexdigest()
        self.fetch.update(id="shared_cold_donor", **{"if": "needs.changes.outputs.shared_cold_images == 'true'"})
        values = self.fetch["with"]
        for name in ("cache-from", "cache-to", "load", "tags", "sbom"):
            values.pop(name, None)
        self.fetch["env"]["DOCKER_BUILD_RECORD_UPLOAD"] = "false"
        values.update(target=policy.COLD_PR_TARGET, outputs=policy.COLD_PR_OUTPUT,
                      platforms="linux/amd64", push="false", provenance="false")

        def check(step=None, workflow=".github/workflows/ci.yml"):
            return policy.docker_fetch(self.root, self.fetch if step is None else step, self.job,
                                       "ElevenID/marty-ui", workflow_path=workflow)

        with mock.patch.object(policy, "COLD_PR_RECIPE_SHA256", recipe), mock.patch.object(
            policy, "SELFHOST_PR_SCRIPT_SHA256", script_hash
        ):
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            for key, value in (
                ("outputs", "type=local,dest=unexpected"),
                ("push", "true"), ("load", "true"), ("platforms", "linux/arm64"),
                ("cache-to", "type=gha,mode=max"), ("tags", "unexpected:latest"), ("provenance", "true"),
            ):
                with self.subTest(key=key):
                    changed = copy.deepcopy(self.fetch)
                    changed["with"][key] = value
                    with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                        check(changed)
            for key, value in (("id", "other-step"), ("if", "always()")):
                with self.subTest(key=key):
                    changed = copy.deepcopy(self.fetch)
                    changed[key] = value
                    with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                        check(changed)
            with self.assertRaisesRegex(ValueError, "reviewed local-only CI step"):
                check(workflow=".github/workflows/cd.yml")
            with self.assertRaisesRegex(ValueError, "intermediate source stage"):
                changed = copy.deepcopy(self.fetch)
                changed["with"]["target"] = "rust-service-acceptance-builder"
                check(changed)
            script.write_bytes(b"#!/bin/sh\nexit 1\n")
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()

    def test_parallel_cold_compile_requires_its_own_reviewed_script(self):
        self.docker_fixture()
        file = self.root / "services/Dockerfile"
        file.write_bytes(file.read_bytes() + b"\n# parallel fixture\n")
        recipe = hashlib.sha256(file.read_bytes()).hexdigest()
        script = self.root / policy.SELFHOST_PR_SCRIPT
        script.parent.mkdir(parents=True, exist_ok=True)
        previous_script = b"#!/bin/sh\n"
        parallel_script = b"#!/bin/sh\n# parallel fixture\n"
        script.write_bytes(parallel_script)
        script_hash = hashlib.sha256(parallel_script).hexdigest()
        self.fetch.update(id="shared_cold_donor", **{"if": "needs.changes.outputs.shared_cold_images == 'true'"})
        values = self.fetch["with"]
        for name in ("cache-from", "cache-to", "load", "tags", "sbom"):
            values.pop(name, None)
        self.fetch["env"]["DOCKER_BUILD_RECORD_UPLOAD"] = "false"
        values.update(target=policy.COLD_PR_TARGET, outputs=policy.COLD_PR_OUTPUT,
                      platforms="linux/amd64", push="false", provenance="false")

        def check():
            return policy.docker_fetch(self.root, self.fetch, self.job, "ElevenID/marty-ui",
                                       workflow_path=".github/workflows/ci.yml")

        with mock.patch.multiple(policy, PARALLEL_COLD_RECIPE_SHA256=recipe,
                                 PARALLEL_COLD_SCRIPT_SHA256=script_hash,
                                 SELFHOST_PR_SCRIPT_SHA256=hashlib.sha256(previous_script).hexdigest()), mock.patch.dict(
            policy.DOCKER_FILE_ALTERNATES, {"services/Dockerfile": (recipe,)}
        ):
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            script.write_bytes(previous_script)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            script.write_bytes(parallel_script)
            for stage in ("rust-service-approval-builder", "rust-service-delegated-use-builder"):
                with self.subTest(stage=stage):
                    values["target"] = stage
                    with self.assertRaisesRegex(ValueError, "intermediate source stage"):
                        check()

    def test_release_seed_context_requires_exact_recipe_and_preceding_signed_restore(self):
        self.docker_fixture()
        paths = {
            "services/Dockerfile": b"# approved optional named context\n",
            policy.RELEASE_SEED_WRAPPER: b"#!/bin/sh\n# compiler digest checked\n",
            policy.RELEASE_SEED_READER: b"# signed restore\n",
            policy.SELFHOST_PR_SCRIPT: b"#!/bin/sh\n",
        }
        digests = {name: hashlib.sha256(data).hexdigest() for name, data in paths.items()}
        retained_wrapper = paths[policy.RELEASE_SEED_WRAPPER] + b"export SCCACHE_IDLE_TIMEOUT=0\n"
        retained_digest = hashlib.sha256(retained_wrapper).hexdigest()
        aligned_reader = paths[policy.RELEASE_SEED_READER] + b"# production Cargo environment\n"
        aligned_reader_digest = hashlib.sha256(aligned_reader).hexdigest()
        smoke_recipe = paths["services/Dockerfile"] + b"# approved narrow ordinary export\n"
        smoke_script = paths[policy.SELFHOST_PR_SCRIPT] + b"# same feature-owning roots\n"
        smoke_recipe_digest = hashlib.sha256(smoke_recipe).hexdigest()
        smoke_script_digest = hashlib.sha256(smoke_script).hexdigest()
        fanout_recipe = paths["services/Dockerfile"] + b"# approved parallel binary stages\n"
        fanout_script = paths[policy.SELFHOST_PR_SCRIPT] + b"# keep canonical selectors\n"
        fanout_recipe_digest = hashlib.sha256(fanout_recipe).hexdigest()
        fanout_script_digest = hashlib.sha256(fanout_script).hexdigest()
        seeded_fanout_recipe = fanout_recipe + b"# read-only seed, independent tmpfs for two fanout stages\n"
        seeded_fanout_digest = hashlib.sha256(seeded_fanout_recipe).hexdigest()
        container_pki_recipe = fanout_recipe + b"# credential-free exact public objects\n"
        container_pki_digest = hashlib.sha256(container_pki_recipe).hexdigest()
        chained_recipe = container_pki_recipe + b"# chained approval and delegated-use, isolated Go worker\n"
        chained_digest = hashlib.sha256(chained_recipe).hexdigest()
        parallel_recipe = container_pki_recipe + b"# parallel compiler stages, isolated Go worker\n"
        parallel_digest = hashlib.sha256(parallel_recipe).hexdigest()
        approval_seed_recipe = parallel_recipe + b"# signed public seed in Approval only\n"
        approval_seed_digest = hashlib.sha256(approval_seed_recipe).hexdigest()
        installer_path = "scripts/install-oid4vcgo-go-toolchain.sh"
        installer_content = b"#!/bin/sh\n# reviewed public Go installer\n"
        installer = self.root / installer_path
        installer.parent.mkdir(parents=True, exist_ok=True)
        installer.write_bytes(installer_content)
        pki_helpers = {
            policy.APPLICATION_PUBLIC_PKI_SEED: b"# reviewed public acquisition\n",
            policy.APPLICATION_CONTAINER_PKI_SEED: b"# reviewed container wrapper\n",
            "services/Dockerfile.dockerignore": (self.root / "services/Dockerfile.dockerignore").read_bytes() + b"# admit exact public files\n",
        }
        pki_digests = {key: hashlib.sha256(data).hexdigest() for key, data in pki_helpers.items()}
        context_original = (self.root / "services/Dockerfile.dockerignore").read_bytes()
        for name, data in pki_helpers.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        original = {}
        for name, data in paths.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                original[name] = path.read_bytes()
            path.write_bytes(data)
        self.fetch.update(id="shared_cold_donor", **{"if": "needs.changes.outputs.shared_cold_images == 'true'"})
        values = self.fetch["with"]
        for name in ("cache-from", "cache-to", "load", "tags", "sbom"):
            values.pop(name, None)
        self.fetch["env"]["DOCKER_BUILD_RECORD_UPLOAD"] = "false"
        values.update(target=policy.COLD_PR_TARGET, outputs=policy.COLD_PR_OUTPUT,
                      platforms="linux/amd64", push="false", provenance="false")
        values["build-contexts"] = policy.RELEASE_SEED_CONTEXT
        restore = copy.deepcopy(policy.RELEASE_SEED_RESTORE)
        self.job["steps"] = [self.check, restore, self.fetch]

        def check():
            return policy.docker_fetch(self.root, self.fetch, self.job, "ElevenID/marty-ui",
                                       workflow_path=".github/workflows/ci.yml")

        with mock.patch.multiple(policy, RELEASE_SEED_RECIPE_SHA256=digests["services/Dockerfile"],
                                 RELEASE_SMOKE_RECIPE_SHA256=smoke_recipe_digest,
                                 RELEASE_SMOKE_SCRIPT_SHA256=smoke_script_digest,
                                 RELEASE_FANOUT_RECIPE_SHA256=fanout_recipe_digest,
                                 RELEASE_FANOUT_SEEDED_RECIPE_SHA256=seeded_fanout_digest,
                                 RELEASE_FANOUT_PKI_RECIPE_SHA256=container_pki_digest,
                                 RELEASE_FANOUT_PKI_CONTEXT_SHA256=pki_digests["services/Dockerfile.dockerignore"],
                                 RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256=chained_digest,
                                 RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256=parallel_digest,
                                 RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256=approval_seed_digest,
                                 RELEASE_CHAINED_PKI_WORKER_CONTEXT_SHA256=pki_digests["services/Dockerfile.dockerignore"],
                                 OID4VCGO_WORKER_INSTALLER_SHA256=hashlib.sha256(installer_content).hexdigest(),
                                 APPLICATION_PUBLIC_PKI_SEED_SHA256=pki_digests[policy.APPLICATION_PUBLIC_PKI_SEED],
                                 APPLICATION_CONTAINER_PKI_SEED_SHA256=pki_digests[policy.APPLICATION_CONTAINER_PKI_SEED],
                                 RELEASE_FANOUT_SCRIPT_SHA256=fanout_script_digest,
                                 RELEASE_SEED_WRAPPER_SHA256=digests[policy.RELEASE_SEED_WRAPPER],
                                 RELEASE_SEED_LIFETIME_WRAPPER_SHA256=retained_digest,
                                 RELEASE_SEED_READER_SHA256=digests[policy.RELEASE_SEED_READER],
                                 RELEASE_SEED_ALIGNED_READER_SHA256=aligned_reader_digest,
                                 NARROW_COLD_PR_SCRIPT_SHA256=digests[policy.SELFHOST_PR_SCRIPT]), mock.patch.dict(
            policy.DOCKER_FILE_ALTERNATES,
            {"services/Dockerfile": (digests["services/Dockerfile"], smoke_recipe_digest, fanout_recipe_digest, seeded_fanout_digest, container_pki_digest, chained_digest, parallel_digest, approval_seed_digest),
             "services/Dockerfile.dockerignore": (pki_digests["services/Dockerfile.dockerignore"],),
             policy.RELEASE_SEED_WRAPPER: (digests[policy.RELEASE_SEED_WRAPPER], retained_digest)}
        ):
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            dockerfile = self.root / "services/Dockerfile"
            command = self.root / policy.SELFHOST_PR_SCRIPT
            dockerfile.write_bytes(smoke_recipe)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            command.write_bytes(smoke_script)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            dockerfile.write_bytes(fanout_recipe)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            command.write_bytes(fanout_script)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            dockerfile.write_bytes(seeded_fanout_recipe)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            dockerfile.write_bytes(container_pki_recipe)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            for name, data in pki_helpers.items():
                with self.subTest(container_pki_input=name):
                    path = self.root / name
                    path.write_bytes(data + b"# unreviewed change\n")
                    with self.assertRaisesRegex(ValueError, "reviewed file changed: " + name):
                        check()
                    path.write_bytes(data)
            for worker_recipe in (chained_recipe, parallel_recipe, approval_seed_recipe):
                dockerfile.write_bytes(worker_recipe)
                self.assertEqual((policy.HELPER, policy.FLAG), check())
                for name, data in {**pki_helpers, installer_path: installer_content}.items():
                    with self.subTest(worker_recipe=worker_recipe, worker_input=name):
                        path = self.root / name
                        path.write_bytes(data + b"# unreviewed change\n")
                        with self.assertRaisesRegex(ValueError, "reviewed file changed: " + name):
                            check()
                        path.write_bytes(data)
            dockerfile.write_bytes(approval_seed_recipe + b"# unreviewed cache mount\n")
            with self.assertRaisesRegex(ValueError, "reviewed file changed: services/Dockerfile"):
                check()
            dockerfile.write_bytes(approval_seed_recipe)
            # The previous context remains valid for old recipes only.
            (self.root / "services/Dockerfile.dockerignore").write_bytes(context_original)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: services/Dockerfile.dockerignore"):
                check()
            (self.root / "services/Dockerfile.dockerignore").write_bytes(pki_helpers["services/Dockerfile.dockerignore"])
            dockerfile.write_bytes(seeded_fanout_recipe)
            command.write_bytes(smoke_script)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            command.write_bytes(fanout_script)
            dockerfile.write_bytes(seeded_fanout_recipe + b"# unreviewed mount")
            with self.assertRaisesRegex(ValueError, "reviewed file changed: services/Dockerfile"):
                check()
            dockerfile.write_bytes(seeded_fanout_recipe)
            self.job["steps"] = [self.check, self.fetch]
            with self.assertRaisesRegex(ValueError, "preceding protected or first-party signed restore"):
                check()
            self.job["steps"] = [self.check, restore, self.fetch]
            dockerfile.write_bytes(smoke_recipe)
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            dockerfile.write_bytes(paths["services/Dockerfile"])
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/build-rust-service-binaries.sh"):
                check()
            command.write_bytes(paths[policy.SELFHOST_PR_SCRIPT])
            (self.root / policy.RELEASE_SEED_WRAPPER).write_bytes(retained_wrapper)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            (self.root / policy.RELEASE_SEED_WRAPPER).write_bytes(paths[policy.RELEASE_SEED_WRAPPER])
            (self.root / policy.RELEASE_SEED_READER).write_bytes(aligned_reader)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            (self.root / policy.RELEASE_SEED_READER).write_bytes(paths[policy.RELEASE_SEED_READER])
            restore.update(policy.RELEASE_SEED_FIRST_PARTY_RESTORE)
            (self.root / policy.RELEASE_SEED_READER).write_bytes(aligned_reader)
            self.assertEqual((policy.HELPER, policy.FLAG), check())
            reviewed_guard = restore["if"]
            for unsafe_guard in (
                reviewed_guard.replace("github.event.pull_request.head.repo.full_name == github.repository && ", ""),
                reviewed_guard.replace("github.event.pull_request.base.ref == 'main'", "true"),
                reviewed_guard.replace("github.event_name == 'pull_request'", "github.event_name == 'pull_request_target'"),
                reviewed_guard.replace("github.repository == 'ElevenID/marty-ui'", "true"),
                reviewed_guard.replace("vars.PRIVATE_FORKS_ENABLED == 'true'", "true"),
                reviewed_guard.replace("needs.changes.outputs.shared_cold_images == 'true'", "true"),
            ):
                with self.subTest(unsafe_guard=unsafe_guard):
                    restore["if"] = unsafe_guard
                    with self.assertRaisesRegex(ValueError, "preceding protected or first-party signed restore"):
                        check()
            restore.update(policy.RELEASE_SEED_RESTORE)
            (self.root / policy.RELEASE_SEED_READER).write_bytes(paths[policy.RELEASE_SEED_READER])
            values["build-contexts"] = "arbitrary=."
            with self.assertRaisesRegex(ValueError, "unreviewed Docker credential/context inputs"):
                check()
            values["build-contexts"] = policy.RELEASE_SEED_CONTEXT
            self.job["steps"] = [self.check, self.fetch, restore]
            with self.assertRaisesRegex(ValueError, "preceding protected or first-party signed restore"):
                check()
            self.job["steps"] = [self.check, restore, self.fetch]
            restore["run"] = "exit 0"
            with self.assertRaisesRegex(ValueError, "preceding protected or first-party signed restore"):
                check()
            restore.update(policy.RELEASE_SEED_RESTORE)
            (self.root / policy.RELEASE_SEED_READER).write_text("unreviewed reader")
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/ci/public_rust_cache.py"):
                check()
            (self.root / policy.RELEASE_SEED_READER).write_bytes(paths[policy.RELEASE_SEED_READER])
            (self.root / policy.RELEASE_SEED_WRAPPER).write_bytes(original[policy.RELEASE_SEED_WRAPPER])
            with self.assertRaisesRegex(ValueError, "reviewed file changed: scripts/ci/run-public-rust-build.sh"):
                check()

    def test_other_action_or_dockerfile_is_rejected(self):
        self.docker_fixture()
        self.fetch["uses"] = "someone/action@" + "a" * 40
        self.reject("unreviewed reader action")
        self.fetch["uses"] = policy.BUILD_ACTION
        self.fetch["with"]["file"] = "other/Dockerfile"
        self.reject("unreviewed Docker context or recipe")

    def test_indirect_reader_environment_cannot_reach_action_outputs(self):
        self.docker_fixture()
        for expression in ("${{ env.PRIVATE_FORKS_READ_TOKEN }}", "${{ env['PRIVATE_FORKS_READ_TOKEN'] }}", "${{ toJSON(env) }}", "${{ env.SERVICES_IMAGE }}"):
            with self.subTest(expression=expression):
                self.fetch["with"]["labels"] = expression
                self.reject("reader environment must not be disclosed")
        self.fetch["with"].pop("labels")
        self.fetch["name"] = "${{ toJSON(env) }}"
        self.reject("reader environment must not be disclosed")

    def test_application_rename_helper_requires_the_paired_reviewed_plan(self):
        self.assert_paired_product_plan("PRODUCT_RENAME_HELPER_SHA256")

    def test_nightly_rename_helper_requires_the_paired_reviewed_plan(self):
        self.assert_paired_product_plan("PRODUCT_NIGHTLY_RENAME_HELPER_SHA256")

    def test_source_label_helper_requires_the_paired_reviewed_plan(self):
        self.assert_paired_product_plan("PRODUCT_SOURCE_LABEL_HELPER_SHA256")

    def assert_paired_product_plan(self, approved_helper):
        fixture = copy.deepcopy(next(f for f in FIXTURES if f["workflow"] == "nightly-release.yml"))
        helper = self.root / policy.PRODUCT_IMAGE_HELPER
        plan = self.root / policy.PRODUCT_PLAN
        renamed_helper = b"reviewed renamed product helper\n"
        renamed_plan = b"reviewed renamed product plan\n"
        with (
            mock.patch.object(policy, approved_helper, hashlib.sha256(renamed_helper).hexdigest()),
            mock.patch.object(policy, "PRODUCT_RENAME_PLAN_SHA256", hashlib.sha256(renamed_plan).hexdigest()),
        ):
            self.assertEqual([], self.findings(fixture["document"], fixture["repository"]))
            helper.write_bytes(renamed_helper)
            self.assertIn("reviewed file missing", "\n".join(self.findings(fixture["document"], fixture["repository"])))
            plan.write_bytes(renamed_plan)
            self.assertEqual([], self.findings(fixture["document"], fixture["repository"]))
            plan.write_bytes(renamed_plan + b"# changed")
            self.assertIn("reviewed file changed", "\n".join(self.findings(fixture["document"], fixture["repository"])))
            plan.write_bytes(renamed_plan)
            helper.write_bytes(renamed_helper + b"# changed")
            self.assertIn("reviewed file changed", "\n".join(self.findings(fixture["document"], fixture["repository"])))

    def test_product_token_condition_cannot_include_non_native_rows(self):
        fixture = copy.deepcopy(next(f for f in FIXTURES if f["workflow"] == "nightly-release.yml"))
        step = fixture["document"]["jobs"]["build-images"]["steps"][-1]
        step["with"]["private-forks-read-token"] = policy.CONDITIONAL
        self.assertIn("limited to enabled native rows", "\n".join(self.findings(fixture["document"], fixture["repository"])))

    def test_original_license_markers_runner_and_action_pinning_rules_remain(self):
        workflow = self.root / ".github/workflows/ci.yml"
        workflow.parent.mkdir(parents=True, exist_ok=True)
        workflow.write_text("on:\n  pull_request_target:\n  pull_request:\njobs:\n  test:\n    runs-on: self-hosted\n    steps:\n      - uses: actions/checkout@main\n")
        marker = self.root / "billing.py"
        marker.write_text("PRODUCT_" + "CATALOG_TOKEN")
        (self.root / "LICENSE").unlink()
        with mock.patch.object(audit, "tracked_files", return_value=[workflow, marker]):
            result = "\n".join(audit.audit(self.root, self.fixture["repository"]))
        for message in ("missing repository license", "private marker", "not pinned", "pull_request_target", "self-hosted"):
            self.assertIn(message, result)


class PublicPkiSeedPolicyTests(unittest.TestCase):
    def test_only_exact_credential_free_core_step_and_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            seed = root / policy.CORE_PUBLIC_PKI_SEED
            seed.parent.mkdir(parents=True)
            seed.write_bytes(b"reviewed public seed")
            digest = hashlib.sha256(seed.read_bytes()).hexdigest()
            original = {
                "runs-on": "ubuntu-26.04",
                "steps": [
                    {"uses": "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4",
                     "with": {"toolchain": "1.97.1"}},
                    copy.deepcopy(policy.CORE_PUBLIC_PKI_SEED_STEP),
                    {"if": policy.FLAG, "env": {policy.TOKEN: policy.DIRECT},
                     "run": "python " + policy.HELPER + " fetch --target host-tuple"},
                ],
            }

            def validate(job, repository="ElevenID/marty-core", name="affected-tests"):
                policy.validate_public_pki_seed(root, repository, ".github/workflows/ci.yml", name, job)

            with mock.patch.object(policy, "CORE_PUBLIC_PKI_SEED_SHA256", digest):
                validate(original)
                for name in (
                    "rust-lint-compat", "platform-tests", "preflight", "kms-role-graphs",
                    "feature-matrix", "feature-combinations", "wasm-tests",
                    "oid4vci-wasm-security", "crypto-wasm-security",
                ):
                    validate(original, name=name)
                for repository, name in (("ElevenID/marty-ui", "affected-tests"), ("ElevenID/marty-core", "other")):
                    with self.assertRaisesRegex(ValueError, "unreviewed public PKI seed step"):
                        validate(original, repository, name)
                for field, value in (("env", {"GH_TOKEN": "x"}), ("run", "python " + policy.CORE_PUBLIC_PKI_SEED),
                                     ("continue-on-error", True)):
                    changed = copy.deepcopy(original)
                    changed["steps"][1][field] = value
                    with self.assertRaisesRegex(ValueError, "unreviewed public PKI seed step"):
                        validate(changed)
                changed = copy.deepcopy(original)
                changed["steps"][0]["with"]["toolchain"] = "nightly"
                with self.assertRaisesRegex(ValueError, "pinned Cargo"):
                    validate(changed)
                changed = copy.deepcopy(original)
                changed["steps"].insert(2, {"run": "echo later"})
                with self.assertRaisesRegex(ValueError, "reviewed reader"):
                    validate(changed)
                seed.write_bytes(b"changed")
                with self.assertRaisesRegex(ValueError, "reviewed file changed"):
                    validate(original)


    def test_verifier_seed_only_precedes_exact_qualified_reader_rows(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            seed = root / policy.CORE_PUBLIC_PKI_SEED
            seed.parent.mkdir(parents=True)
            seed.write_bytes(b"reviewed seed")
            scope = root / policy.VERIFIER_SCOPE_PATH
            scope.write_bytes(b"reviewed scope")
            with mock.patch.multiple(
                policy, VERIFIER_PUBLIC_PKI_SEED_SHA256=hashlib.sha256(seed.read_bytes()).hexdigest(),
                VERIFIER_SCOPE_SHA256=hashlib.sha256(scope.read_bytes()).hexdigest(),
            ):
                for name, guard, matrix, readers, toolchain_guard in (
                    ("test-rust", policy.VERIFIER_MATRIX_TRUST,
                     {"task": ["tests", "clippy", "portable"]}, policy.VERIFIER_FETCHES,
                     "steps.scope.outputs.mode == 'full'"),
                    ("security", policy.VERIFIER_AUDIT_TRUST, None,
                     {policy.VERIFIER_AUDIT_TRUST: policy.VERIFIER_FETCH_COMMAND},
                     "github.event_name != 'pull_request' || (steps.scope.outputs.mode != 'docs' && steps.scope.outputs.mode != 'frontend')"),
                ):
                    job = {"runs-on": "ubuntu-26.04", "steps": [
                        copy.deepcopy(policy.VERIFIER_SCOPE_STEP),
                        {"uses": "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4",
                         "if": toolchain_guard, "with": {"toolchain": "1.97.1"}},
                        dict(policy.CORE_PUBLIC_PKI_SEED_STEP, **{"if": guard}),
                        *({"if": condition, "env": {policy.TOKEN: policy.DIRECT}, "run": command}
                          for condition, command in readers.items()),
                    ]}
                    if matrix:
                        job["strategy"] = {"matrix": matrix}

                    def validate(candidate, repo="ElevenID/marty-verifier", workflow=".github/workflows/ci.yml"):
                        policy.validate_public_pki_seed(root, repo, workflow, name, candidate)

                    validate(job)
                    for field, value in (("env", {"GH_TOKEN": "x"}), ("if", policy.FLAG), ("run", "python other.py")):
                        changed = copy.deepcopy(job)
                        changed["steps"][2][field] = value
                        with self.assertRaises(ValueError):
                            validate(changed)
                    for index, field, value in ((0, "run", "python other.py"), (1, "with", {"toolchain": "nightly"}),
                                                 (3, "run", "python other.py")):
                        changed = copy.deepcopy(job)
                        changed["steps"][index][field] = value
                        with self.assertRaises(ValueError):
                            validate(changed)
                    changed = copy.deepcopy(job)
                    changed["steps"].insert(3, {"run": "echo later"})
                    with self.assertRaises(ValueError):
                        validate(changed)
                    with self.assertRaises(ValueError):
                        validate(job, workflow=".github/workflows/release.yml")
                    with self.assertRaises(ValueError):
                        validate(job, repo="ElevenID/marty-credentials")
                seed.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    validate(job)


class ApplicationPublicPkiSeedPolicyTests(unittest.TestCase):
    def test_codeql_public_seed_only_for_exact_scoped_reader(self):
        guard = "vars.PRIVATE_FORKS_ENABLED == 'true' && steps.scope.outputs.analyze == 'true' && steps.test_only.outputs.skip != 'true'"
        workflow = ".github/workflows/codeql-rust.yml"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / policy.APPLICATION_PUBLIC_PKI_SEED
            script.parent.mkdir(parents=True)
            script.write_bytes(b"reviewed application seed")
            digest = hashlib.sha256(script.read_bytes()).hexdigest()
            job = {
                "runs-on": "ubuntu-26.04",
                "steps": [
                    {"uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                     "if": guard, "with": {"toolchain": "1.95.0"}},
                    {"name": policy.APPLICATION_PUBLIC_PKI_SEED_NAME, "if": guard,
                     "shell": "bash", "working-directory": "${{ github.workspace }}",
                     "run": "python3 -I " + policy.APPLICATION_PUBLIC_PKI_SEED + " --lock rust/Cargo.lock"},
                    {"name": "Fetch locked private fork dependencies", "if": guard, "shell": "bash",
                     "working-directory": "${{ github.workspace }}",
                     "env": {policy.TOKEN: policy.DIRECT},
                     "run": f'python3 "{policy.HELPER}" fetch --manifest-path "rust/Cargo.toml"'},
                ],
            }

            def validate(candidate, path=workflow, name="analyze-rust",
                         repo="ElevenID/marty-ui", repo_id=policy.APPLICATION_RENAME_ID):
                policy.validate_application_public_pki_seed(root, repo, repo_id, path, name, candidate)

            with mock.patch.object(policy, "APPLICATION_PUBLIC_PKI_SEED_SHA256", digest):
                validate(job)
                validate(job, repo="ElevenID/application")
                for options in (
                    {"path": ".github/workflows/ci.yml"},
                    {"name": "rust-supply-chain"},
                    {"repo": "ElevenID/marty-verifier"},
                    {"repo_id": "wrong"},
                ):
                    with self.assertRaises(ValueError):
                        validate(job, **options)
                variants = (
                    lambda j: j.update({"runs-on": "self-hosted"}),
                    lambda j: j["steps"][0].update({"if": policy.FLAG}),
                    lambda j: j["steps"][0]["with"].update({"toolchain": "stable"}),
                    lambda j: j["steps"][0].update({"env": {policy.TOKEN: policy.DIRECT}}),
                    lambda j: j["steps"][1].update({"if": policy.FLAG}),
                    lambda j: j["steps"][1].update({"env": {policy.TOKEN: policy.DIRECT}}),
                    lambda j: j["steps"][1].update({"run": j["steps"][1]["run"] + " --wrong"}),
                    lambda j: j["steps"][2].update({"if": policy.FLAG}),
                    lambda j: j["steps"][2].update({"run": j["steps"][2]["run"] + " --offline"}),
                    lambda j: j["steps"][2].update({"env": {}}),
                    lambda j: j["steps"].insert(2, {"run": "true"}),
                )
                for variant in variants:
                    candidate = copy.deepcopy(job)
                    variant(candidate)
                    with self.assertRaises(ValueError):
                        validate(candidate)
                script.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    validate(job)

    def test_only_exact_application_identity_lock_and_reader(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / policy.APPLICATION_PUBLIC_PKI_SEED
            script.parent.mkdir(parents=True)
            script.write_bytes(b"reviewed application seed")
            digest = hashlib.sha256(script.read_bytes()).hexdigest()
            with mock.patch.object(policy, "APPLICATION_PUBLIC_PKI_SEED_SHA256", digest):
                for name, lock in policy.APPLICATION_PUBLIC_PKI_SEED_LOCKS.items():
                    manifest = lock.removesuffix("Cargo.lock") + "Cargo.toml"
                    job = {
                        "runs-on": "ubuntu-26.04",
                        "steps": [
                            {"uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                             "with": {"toolchain": "1.95.0"}},
                            {"name": policy.APPLICATION_PUBLIC_PKI_SEED_NAME, "if": policy.FLAG,
                             "shell": "bash", "working-directory": "${{ github.workspace }}",
                             "run": "python3 -I " + policy.APPLICATION_PUBLIC_PKI_SEED + " --lock " + lock},
                            {"if": policy.FLAG, "env": {policy.TOKEN: policy.DIRECT},
                             "run": f'python3 "{policy.HELPER}" fetch --manifest-path "{manifest}" --target host-tuple'},
                        ],
                    }
                    for repository in ("ElevenID/marty-ui", "ElevenID/application"):
                        policy.validate_application_public_pki_seed(
                            root, repository, policy.APPLICATION_RENAME_ID, ".github/workflows/ci.yml", name, job)
                    with self.assertRaisesRegex(ValueError, "unreviewed Application public PKI seed"):
                        policy.validate_application_public_pki_seed(
                            root, "ElevenID/application", "wrong", ".github/workflows/ci.yml", name, job)
                    changed = copy.deepcopy(job)
                    changed["steps"][1]["env"] = {"GH_TOKEN": "unexpected"}
                    with self.assertRaisesRegex(ValueError, "unreviewed Application public PKI seed"):
                        policy.validate_application_public_pki_seed(
                            root, "ElevenID/marty-ui", policy.APPLICATION_RENAME_ID, ".github/workflows/ci.yml", name, changed)
                    changed = copy.deepcopy(job)
                    changed["steps"][2]["run"] += " --offline"
                    with self.assertRaisesRegex(ValueError, "exact locked reader"):
                        policy.validate_application_public_pki_seed(
                            root, "ElevenID/marty-ui", policy.APPLICATION_RENAME_ID, ".github/workflows/ci.yml", name, changed)


    def test_extended_application_jobs_only_admit_exact_reader_and_runner(self):
        cases = {
            "test-native-operator": (
                policy.FLAG, '"rust/Cargo.toml" --target host-tuple --target x86_64-unknown-linux-musl'),
            "rust-lint-policy": (
                policy.FLAG, '"rust/Cargo.toml" --manifest-path ".github/feature-regression/rust-probe/Cargo.toml"'),
            "test-release-contracts": (
                policy.FLAG + " && needs.changes.outputs.rollback_test_only != 'true' && needs.changes.outputs.didcomm_release_test_only != 'true'",
                '"rust/Cargo.toml"'),
            "rust-supply-chain": (policy.FLAG, '"rust/Cargo.toml"'),
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / policy.APPLICATION_PUBLIC_PKI_SEED
            script.parent.mkdir(parents=True)
            script.write_bytes(b"reviewed application seed")
            digest = hashlib.sha256(script.read_bytes()).hexdigest()
            with mock.patch.object(policy, "APPLICATION_PUBLIC_PKI_SEED_SHA256", digest):
                for name, (guard, reader) in cases.items():
                    job = {
                        "runs-on": "ubuntu-26.04",
                        "steps": [
                            {"uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                             "with": {"toolchain": "1.95.0"}},
                            {"name": policy.APPLICATION_PUBLIC_PKI_SEED_NAME, "if": guard,
                             "shell": "bash", "working-directory": "${{ github.workspace }}",
                             "run": "python3 -I " + policy.APPLICATION_PUBLIC_PKI_SEED + " --lock rust/Cargo.lock"},
                            {"if": guard, "env": {policy.TOKEN: policy.DIRECT},
                             "run": f'python3 "{policy.HELPER}" fetch --manifest-path {reader}'},
                        ],
                    }
                    if name == "test-native-operator":
                        job["runs-on"] = "${{ matrix.runner }}"
                        job["strategy"] = {"matrix": copy.deepcopy(policy.APPLICATION_NATIVE_FETCH_MATRIX)}
                    def validate(candidate):
                        policy.validate_application_public_pki_seed(
                            root, "ElevenID/marty-ui", policy.APPLICATION_RENAME_ID,
                            ".github/workflows/ci.yml", name, candidate)
                    with self.subTest(job=name):
                        validate(job)
                    mutations = (
                        ("seed guard", lambda j: j["steps"][1].update({"if": "true"})),
                        ("seed env", lambda j: j["steps"][1].update({"env": {policy.TOKEN: policy.DIRECT}})),
                        ("seed lock", lambda j: j["steps"][1].update({"run": j["steps"][1]["run"] + " --wrong"})),
                        ("reader guard", lambda j: j["steps"][2].update({"if": "true"})),
                        ("reader command", lambda j: j["steps"][2].update({"run": j["steps"][2]["run"] + " --offline"})),
                        ("reader credential", lambda j: j["steps"][2].update({"env": {}})),
                        ("toolchain", lambda j: j["steps"][0]["with"].update({"toolchain": "stable"})),
                        ("placement", lambda j: j["steps"].insert(2, {"run": "true"})),
                        ("runner", lambda j: j.update({"runs-on": "self-hosted"})),
                    )
                    for variant, mutate in mutations:
                        with self.subTest(job=name, variant=variant):
                            changed = copy.deepcopy(job)
                            mutate(changed)
                            with self.assertRaises(ValueError):
                                validate(changed)
                    if name == "test-native-operator":
                        changed = copy.deepcopy(job)
                        changed["strategy"]["matrix"]["include"][0]["runner"] = "self-hosted"
                        with self.assertRaises(ValueError):
                            validate(changed)
                    if name == "test-release-contracts":
                        for idx in (1, 2):
                            changed = copy.deepcopy(job)
                            changed["steps"][idx]["if"] = policy.FLAG
                            with self.assertRaises(ValueError):
                                validate(changed)


if __name__ == "__main__":
    unittest.main()
