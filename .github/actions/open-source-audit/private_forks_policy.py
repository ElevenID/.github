"""Validate the reviewed source-reader boundary, without executing repository code.

This is a limited policy for owner-authored internal workflows. The separately
reviewed helper enforces event trust and Git credential scope at runtime; its
digest is part of this policy, not a repository-controlled exemption.
"""
from __future__ import annotations

import hashlib
import re
import shlex
from pathlib import Path

import yaml


TOKEN = "PRIVATE_FORKS_READ_TOKEN"
FLAG = "vars.PRIVATE_FORKS_ENABLED == 'true'"
NATIVE = FLAG + " && (matrix.role == 'services' || matrix.role == 'migrations')"
DIRECT = "${{ secrets." + TOKEN + " }}"
CONDITIONAL = "${{ " + FLAG + " && secrets." + TOKEN + " || '' }}"
NATIVE_TOKEN = "${{ " + NATIVE + " && secrets." + TOKEN + " || '' }}"
FLAG_VALUE = "${{ " + FLAG + " && 'true' || 'false' }}"
RECORD_VALUE = "${{ vars.PRIVATE_FORKS_ENABLED != 'true' && 'true' || 'false' }}"
HELPER = ".github/scripts/private-forks.py"
HELPER_SHA256 = "dab5eb206c9548f3a1074f604b9e516058ed4094415cb05df0036eda935f8fc4"
ADDITIONAL_HELPER_SHA256 = {
    "ElevenID/Marty": "664270ad7727c87bac5d8314c57a98e59e14e97412fc2f73b0c8a8a510b0d62c",
    "ElevenID/marty-authenticator": "664270ad7727c87bac5d8314c57a98e59e14e97412fc2f73b0c8a8a510b0d62c",
}
REPOSITORIES = {"ElevenID/marty-" + name for name in ("core", "ui", "verifier", "credentials")} | set(ADDITIONAL_HELPER_SHA256)
APPLICATION_RENAME_ID = "1140864197"
APPLICATION_RENAME_HELPER_SHA256 = "3ae3fae7003073672ec6887a2f8dc38e3915152f0b3c4aa1b04643c115d4ab1d"
# Core #499: same reviewed credential/event boundary, plus a named host-only fetch.
CORE_HOST_FETCH_HELPER_SHA256 = "14f9e770a0eb583139ced0dd7e63b5d1ed4bb7def411e128ba9fc1b65835d42a"
# Core #506: exact reviewed public-only, job-local Git acquisition before the
# normal locked reader. No credentials, cache transfer, or mutable revision.
CORE_PUBLIC_PKI_SEED = "scripts/ci_seed_public_pki.py"
CORE_PUBLIC_PKI_SEED_SHA256 = "c1c600573afc5c7dbb2adb04b94286ca8a0a8dcae133ac6bd0f57ee390729c24"
CORE_PUBLIC_PKI_SEED_JOBS = {
    "affected-tests", "rust-lint-compat", "platform-tests",
    "preflight", "kms-role-graphs", "feature-matrix", "feature-combinations",
    "wasm-tests", "oid4vci-wasm-security", "crypto-wasm-security",
}
CORE_PUBLIC_PKI_SEED_STEP = {
    "name": "Seed exact public PKI Git objects",
    "if": FLAG,
    "shell": "bash",
    "working-directory": "${{ github.workspace }}",
    "run": "python -I " + CORE_PUBLIC_PKI_SEED,
}
# Core affected-test rows select their exact candidate before acquiring any
# private dependencies. The old unconditional fetch remains approved.
CORE_AFFECTED_SCOPE_PATH = "scripts/ci_affected_packages.py"
CORE_AFFECTED_SCOPE_SHA256 = "0552514c152c53a5a827a9bfc45b97f99adb07c703144f922ac2d3563d1635d2"
CORE_AFFECTED_FETCH = "vars.PRIVATE_FORKS_ENABLED == 'true' && (steps.affected.outputs.all != 'false' || (matrix.check == 'workspace' && steps.affected.outputs.has_packages != 'false') || (matrix.check == 'security-and-benchmarks' && (contains(steps.affected.outputs.packages, 'marty-crypto') || contains(steps.affected.outputs.packages, 'marty-verification') || contains(steps.affected.outputs.packages, 'marty-iso18013') || contains(steps.affected.outputs.packages, 'marty-bindings') || contains(steps.affected.outputs.packages, 'marty-didcomm') || contains(steps.affected.outputs.packages, 'marty-oid4vci'))))"
CORE_AFFECTED_SCOPE_STEP = {
    "name": "Select affected packages and reverse dependencies",
    "id": "affected",
    "env": {
        "BASE_SHA": "${{ github.event.pull_request.base.sha }}",
        "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
        "CARGO_NET_OFFLINE": "true"
    },
    "shell": "bash",
    "run": "set -euo pipefail\n# Diff the exact checked-out synthetic merge, not an unrelated branch head.\n# If the shallow checkout cannot prove both parents, retain all tests.\nif [[ \"$BASE_SHA\" =~ ^[0-9a-f]{40}$ && \"$HEAD_SHA\" =~ ^[0-9a-f]{40}$ ]] &&\n   [[ \"$(git rev-parse --verify HEAD)\" == \"$GITHUB_SHA\" ]] &&\n   [[ \"$(git rev-parse --verify HEAD^1)\" == \"$BASE_SHA\" ]] &&\n   [[ \"$(git rev-parse --verify HEAD^2)\" == \"$HEAD_SHA\" ]] &&\n   python scripts/ci_affected_packages.py --base \"$BASE_SHA\" --head \"$GITHUB_SHA\"; then\n  :\nelse\n  printf '%s\\n' 'all=true' 'packages=' 'has_packages=false' >> \"$GITHUB_OUTPUT\"\nfi\n"
}
CORE_AFFECTED_SEED_STEP = dict(CORE_PUBLIC_PKI_SEED_STEP, **{"if": CORE_AFFECTED_FETCH})
# Application: same exact public pins on its separately qualified 1.95.0 toolchain.
APPLICATION_PUBLIC_PKI_SEED = "scripts/ci/ci_seed_public_pki.py"
APPLICATION_PUBLIC_PKI_SEED_SHA256 = "c263afcb221e8f4bf21c3d214297984898e86774c83290dcafbf5cb7ec9dd32f"
APPLICATION_PUBLIC_PKI_SEED_LOCKS = {
    "test-rust-feature-probe": ".github/feature-regression/rust-probe/Cargo.lock",
    "test-openbao-didcomm-plugin": "rust/Cargo.lock",
    "test-rust-services": "rust/Cargo.lock",
    "test-rust-service-images": "rust/Cargo.lock",
}
APPLICATION_PUBLIC_PKI_SEED_NAME = "Seed exact Application public PKI Git objects"
# CodeQL needs the same reviewed public Git objects, but only when its
# full-analysis reader is selected. Retain the existing locked fetch verbatim.
APPLICATION_CODEQL_PKI_GUARD = FLAG + " && steps.scope.outputs.analyze == 'true' && steps.test_only.outputs.skip != 'true'"
APPLICATION_CODEQL_PKI_WORKFLOW = ".github/workflows/codeql-rust.yml"
# The remaining exact host readers use either full lock acquisition or the
# pinned native host+musl matrix. Preserve their existing execution guards.
APPLICATION_PUBLIC_PKI_EXTENDED_READERS = {
    "test-native-operator": (FLAG, '"rust/Cargo.toml" --target host-tuple --target x86_64-unknown-linux-musl'),
    "rust-lint-policy": (FLAG, '"rust/Cargo.toml" --manifest-path ".github/feature-regression/rust-probe/Cargo.toml"'),
    "test-release-contracts": (
        FLAG + " && needs.changes.outputs.rollback_test_only != 'true' && needs.changes.outputs.didcomm_release_test_only != 'true'",
        '"rust/Cargo.toml"',
    ),
    "rust-supply-chain": (FLAG, '"rust/Cargo.toml"'),
}
CORE_HOST_FETCH_JOBS = {"kms-role-graphs", "affected-tests", "platform-tests"}
# Core browser lanes build only the native build tools and the browser target.
CORE_WASM_FETCH_JOBS = {"wasm-tests", "oid4vci-wasm-security", "crypto-wasm-security"}
APPLICATION_HOST_FETCH_MANIFESTS = {
    "test-rust-feature-probe": ".github/feature-regression/rust-probe/Cargo.toml",
    "test-openbao-didcomm-plugin": "rust/Cargo.toml",
    "test-rust-services": "rust/Cargo.toml",
    "test-rust-service-images": "rust/Cargo.toml",
}
APPLICATION_NATIVE_FETCH_MATRIX = {
    "include": [{
        "runner": "ubuntu-26.04",
        "arch": "amd64",
        "timeout_minutes": "30",
        "target": "x86_64-unknown-linux-musl",
        "elf_machine": "Advanced Micro Devices X86-64",
    }],
}
# Verifier's classifier skips only proven docs/frontend candidates; the protected
# frontend and dependency/native plans remain full. Each full matrix row uses
# the exact acquisition graph it needs; protected audit stays full.
VERIFIER_SCOPE_PATH = "scripts/ci_scope.py"
VERIFIER_SCOPE_SHA256 = "808e652a03811a58ee0bef9b75b20938fc55a535eb3af428f0a820b26cf5cba8"
VERIFIER_SCOPE_STEP = {
    "name": "Classify the exact candidate diff",
    "id": "scope",
    "working-directory": "${{ github.workspace }}",
    "env": {
        "BASE_SHA": "${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha }}",
        "HEAD_SHA": "${{ github.sha }}",
        "EVENT_NAME": "${{ github.event_name }}",
    },
    "run": "python3 scripts/ci_scope.py",
}
VERIFIER_MATRIX_TRUST = FLAG + " && steps.scope.outputs.mode == 'full'"
VERIFIER_AUDIT_TRUST = FLAG + (
    " && (github.event_name != 'pull_request' || "
    "(steps.scope.outputs.mode != 'docs' && steps.scope.outputs.mode != 'frontend'))"
)
VERIFIER_FETCH_PREFIX = FLAG + " && steps.scope.outputs.mode == 'full' && matrix.task == "
VERIFIER_FETCH_COMMAND = 'python "$GITHUB_WORKSPACE/.github/scripts/private-forks.py" fetch --manifest-path "$GITHUB_WORKSPACE/Cargo.toml"'
VERIFIER_FETCHES = {
    VERIFIER_FETCH_PREFIX + "'tests'": VERIFIER_FETCH_COMMAND,
    VERIFIER_FETCH_PREFIX + "'clippy'": VERIFIER_FETCH_COMMAND + " --target host-tuple",
    VERIFIER_FETCH_PREFIX + "'portable'": VERIFIER_FETCH_COMMAND + " --target host-tuple --target wasm32-unknown-unknown",
}
# Verifier uses the same exact, public-only shallow acquisition, qualified
# for its repository identity and pinned Cargo version.
VERIFIER_PUBLIC_PKI_SEED_SHA256 = "e3c125458b7d257b5d98c405a78390583b3e83233e4659f9cd302463237cc8fb"
# Credentials already qualifies a first-parent diff before selecting native/Python
# (full only) and WASM (not docs) builds. Keep the credential-free check broader.
CREDENTIALS_SCOPE_PATH = "scripts/ci_scope.py"
CREDENTIALS_SCOPE_SHA256 = "6054434d9c9eea224b03527f6db7bccce64c8891acbc94e9284cde1b5141ba22"
CREDENTIALS_SCOPE_STEP = {
    "name": "Classify the exact candidate diff",
    "id": "scope",
    "shell": "bash",
    "working-directory": "marty-credentials",
    "env": {
        "BASE_SHA": "${{ github.event.merge_group.base_sha || github.event.pull_request.base.sha }}",
        "HEAD_SHA": "${{ github.sha }}",
    },
    "run": "python3 scripts/ci_scope.py",
}
CREDENTIALS_FULL_FETCH = FLAG + " && steps.scope.outputs.mode == 'full'"
CREDENTIALS_WASM_FETCH = FLAG + " && steps.scope.outputs.mode != 'docs'"
CREDENTIALS_FETCH_COMMAND = 'python "$GITHUB_WORKSPACE/marty-credentials/.github/scripts/private-forks.py" fetch --manifest-path '
CREDENTIALS_SCOPED_FETCHES = {
    "test-rust": (CREDENTIALS_FULL_FETCH, {
        CREDENTIALS_FETCH_COMMAND + '"$GITHUB_WORKSPACE/marty-credentials/Cargo.toml" --target host-tuple',
    }),
    "test-local-python-binding": (CREDENTIALS_FULL_FETCH, {
        CREDENTIALS_FETCH_COMMAND + '"$GITHUB_WORKSPACE/marty-credentials/Cargo.toml"',
        CREDENTIALS_FETCH_COMMAND + '"$GITHUB_WORKSPACE/marty-core/Cargo.toml"',
    }),
    "test-wasm": (CREDENTIALS_WASM_FETCH, {
        CREDENTIALS_FETCH_COMMAND + '"$GITHUB_WORKSPACE/marty-credentials/Cargo.toml"',
    }),
}
EVENTS = {"pull_request", "merge_group", "push", "workflow_dispatch", "schedule", "repository_dispatch"}
CONDITIONS = {
    FLAG, NATIVE,
    FLAG + " && needs.changes.outputs.rollback_test_only != 'true' && needs.changes.outputs.didcomm_release_test_only != 'true'",
    FLAG + " && steps.update.outputs.changed == 'true'",
    FLAG + " && steps.core-wheel-cache.outputs.cache-hit != 'true'",
    FLAG + " && matrix.language == 'rust'",
    FLAG + " && steps.scope.outputs.analyze == 'true' && steps.test_only.outputs.skip != 'true'",
}
HELPER_PATHS = {
    "ElevenID/marty-core": {HELPER},
    "ElevenID/Marty": {HELPER},
    "ElevenID/marty-authenticator": {HELPER},
    "ElevenID/marty-ui": {HELPER, "marty-ui/" + HELPER, "$RUNNER_TEMP/marty-private-forks.py"},
    "ElevenID/marty-verifier": {"$GITHUB_WORKSPACE/" + HELPER, "$GITHUB_WORKSPACE/private-forks-ci/" + HELPER},
    "ElevenID/marty-credentials": {"$GITHUB_WORKSPACE/" + HELPER, "$GITHUB_WORKSPACE/marty-credentials/" + HELPER},
}
CORE_PACKAGES = {"marty-crypto", "marty-verification", "marty-biometrics", "marty-secure-storage", "marty-types", "marty-oid4vci"}
BUILD_ACTION = "docker/build-push-action@c3c9e263c25d99ce0380d002d59b67737d91b0dc"
PRODUCT_ACTION = "./.github/actions/build-product-image"
# These are the reviewed secret-mount implementations, not whole workflows.
DOCKER_FILES = {
    "services/Dockerfile": "39a407063f7cbf89eb23c4d7121db3df69cfa826be1e2fb0e125733711e74362",
    "services/Dockerfile.migrations": "66cd05d2153f018cf1637a5f4a73864ff73ea01550ea06cc10d670a7df7bbb3d",
    "rust/services/Dockerfile.ci": "15a6b1386bbe916c0a353067ec72dd814012c8d6b26dca93e82a39c4e5c85974",
    "scripts/ci/run-public-rust-build.sh": "092240cb773a65fb97ee5d8454ee2bf47fa1cf2fa0ea045b9a1c0adf06652f8c",
    "services/Dockerfile.dockerignore": "cb704677050baa10021003ece3ce4d70381ed3321e654341397150d3237899e6",
    "services/Dockerfile.migrations.dockerignore": "a104071b34eb62679bc002542d78373e74ee18f75a81307a94e87c6598ee42ea",
    "rust/services/Dockerfile.ci.dockerignore": "02f8efd45cb13431c6f60402f6298111f93f737c72800a1d7e08748a7d7921dd",
}
# Only this paired services recipe and script may use the PR acceptance target.
SELFHOST_PR_RECIPE_SHA256 = "617553e45d60e7889787087398e0ea6216888308878d3a85c2a969e114c32954"
SELFHOST_PR_SCRIPT = "scripts/build-rust-service-binaries.sh"
SELFHOST_PR_SCRIPT_SHA256 = "88e2c0dad8b0a8b50aeb56aca26f4459b4ae165c86ed4ed827980bc0c36aa66d"
SELFHOST_PR_TARGET = (
    "${{ github.event_name == 'pull_request' && vars.PRIVATE_FORKS_ENABLED == 'true' "
    "&& 'selfhost-issuance-acceptance' || 'rust-service-runtime-full' }}"
)

# The ordinary shared-build export contains only the reviewed executable files.
COLD_PR_RECIPE_SHA256 = "0ff3fca1b95db535de1d628b449064b10667b03aef8d78d9112ae0db304e3cab"
PARALLEL_COLD_RECIPE_SHA256 = "118c567ff79bbdfa152abbb104c6a8148a3e184155f3499a81fe2f0a982a43d4"
SHARED_UBUNTU_COLD_RECIPE_SHA256 = "66d23e392254879924763fe33468f87aee13478727a12f33f1f181f40c5466a9"
PARALLEL_COLD_SCRIPT_SHA256 = "fe680b7ab8ced45527582c109e3409457d2ea7ae6638019f009024933c4a50a9"
NARROW_COLD_PR_RECIPE_SHA256 = "6eceaff90f5e70ac4a7f45a8c7fec56ee2c97fa614ab53e42555b8ae9ac6cfea"
NARROW_COLD_PR_SCRIPT_SHA256 = "c3522dbfcfe7e9157f1b348239e3514d6c6aa15d2ddaf44c79968c57a89542a2"
COLD_PR_TARGET = (
    "${{ github.event_name == 'pull_request' && 'rust-service-ci-primary-export' "
    "|| 'rust-service-runtime-full' }}"
)
COLD_PR_OUTPUT = "type=local,dest=${{ runner.temp }}/shared-cold-service-runtime"

# The protected App build may consume this independently verified public compiler seed.
RELEASE_SEED_RECIPE_SHA256 = "aad58b01ff27f34f4580157f71b821efcb7ec761bf3be4f4a6b5961c83442d43"
RELEASE_SMOKE_RECIPE_SHA256 = "91c8257490dde1414519da51866331753361d7b0c9b7c82adf9dc958a3c1a4aa"
RELEASE_SMOKE_SCRIPT_SHA256 = "8da60041772f32de982df24b056d7a9835116a0a35fcc6938c535f654d5d089c"
RELEASE_FANOUT_RECIPE_SHA256 = "e80c4845a87de5eb1a9e828daf3c0fb3d18980b8405adb782ea66b836d3d4714"
# marty-ui #2366: independent credential-free, checksum-pinned Go worker stage;
# the existing private Rust build stages, seed inputs, and reader are unchanged.
OID4VCGO_WORKER_RECIPE_SHA256 = "df1bbe4b95d9811facf033afd14fdc0d1e5ff8c9c2f54cd36f8af91c364381ba"
OID4VCGO_WORKER_CI_RECIPE_SHA256 = "b4e5fa5e25cf2d41215868516f55f4afc56c3e0aa53d2f367a747e43aecdb3cc"
# Only the dedicated Flow runtime gains the same pinned public worker copy.
OID4VCGO_FLOW_CI_RECIPE_SHA256 = "90b066c8f858bd3a97cb977df6d49452ba460c49465f381e441b41b5147927b0"
# Dedicated Presentation Policy now runs the same credential-free proof worker.
OID4VCGO_POLICY_CI_RECIPE_SHA256 = "a448081032c2d051bf706cd842950290e87b6e5f5fa6232d8750be683836b37d"
OID4VCGO_WORKER_CONTEXT_SHA256 = "49bbad6f37fc69d20e31c46e0aab6f67d612856b2845f65e6c9a28f201446968"
OID4VCGO_WORKER_CI_CONTEXT_SHA256 = "744e0909121d1fadaec20c9bbbbbb47ec9a9e64b38d3125ad7465e9035078587"
OID4VCGO_WORKER_INSTALLER_SHA256 = "e07544af991b1c6ded73a8ee5a92a4260b78b16d6df7b397f9e8f0d1ca4c81bf"
# Same fanout stages; approval and delegated-use consume the signed registry seed in isolated tmpfs.
RELEASE_FANOUT_SEEDED_RECIPE_SHA256 = "62b824fb1fac3033357b04891ce34f7cf52fb01b0d96d6957e4431d5d1c3259d"
# Same fanout stages with a credential-free exact public PKI Git acquisition.
RELEASE_FANOUT_PKI_RECIPE_SHA256 = "da21d23b3050e414a5de22c3e9a8cf701ee83ca3b005abe0996047d1759d6964"
RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256 = "28c144c4bcae1fc71f8f0f43052a6c2b18c4643fc37fdaac4da3273fc40ec701"
RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256 = "644059489c0dcb9aa966da1df53dea9e07c8fe650bcf4bd043bca47e190b8b6a"
# Same parallel recipe, with the existing signed public seed mounted only for Approval.
RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256 = "74e95a1faac828d1538be5ab1b2b71f671250ee98de9a00979fabafcd5a3d1a6"
RELEASE_CHAINED_PKI_WORKER_CONTEXT_SHA256 = "46bbda9fde3438c3c4b6a012ee84da97f41480e7b47c34d06191a5c14d2a6137"
RELEASE_FANOUT_PKI_CONTEXT_SHA256 = "352ff5f64eb7fe9acd8f36ba80451811f11937c71e4e902a37ee6fbaa196b151"
APPLICATION_CONTAINER_PKI_SEED = "scripts/ci/seed-container-public-pki.py"
APPLICATION_CONTAINER_PKI_SEED_SHA256 = "7a078daf4473d29ba9765a065dff9e93b3c36b034cf2e23d4f0e1a07ceb4db81"
RELEASE_FANOUT_SCRIPT_SHA256 = "9596fc5defe042607abb3ab83ae73dd2f752579b54f7ab09870ae60d68d03cb4"
RELEASE_SEED_WRAPPER = "scripts/ci/run-public-rust-build.sh"
RELEASE_SEED_WRAPPER_SHA256 = "b1232836e594ea2c807f7b880a2d1c8a916117cb8ada14aaec1229788dd3596a"
RELEASE_SEED_LIFETIME_WRAPPER_SHA256 = "9765ee318d88c14f2e5fe6e0aa66ea9e8058d2a4b26766db968111f379129423"
RELEASE_SEED_READER = "scripts/ci/public_rust_cache.py"
RELEASE_SEED_READER_SHA256 = "b9eadb9187abd394f8e77facffd5fd3865b35307b791422a3344c47a0fc008bc"
RELEASE_SEED_ALIGNED_READER_SHA256 = "38e268e3838c2b7820ef494fb89a5a4ea08156bbd208df8db198e9b297fc4af3"
RELEASE_SEED_CONTEXT = "${{ steps.release_seed_context.outputs.restored == 'true' && format('marty-release-compiler-seed={0}/marty-release-seed', runner.temp) || '' }}"
RELEASE_SEED_RESTORE = {
    'name': 'Restore the signed public release compiler seed',
    'id': 'release_seed_context',
    'if': "github.event_name == 'merge_group' && needs.changes.outputs.shared_cold_images == 'true' && vars.PRIVATE_FORKS_ENABLED == 'true'",
    'env': {'GH_TOKEN': '${{ github.token }}'},
    'run': 'python3 scripts/ci/public_rust_cache.py restore-release-context --repository "$GITHUB_REPOSITORY" --output "$RUNNER_TEMP/marty-release-seed"',
}

RELEASE_SEED_FIRST_PARTY_RESTORE = {
    **RELEASE_SEED_RESTORE,
    'if': (
        "(github.event_name == 'merge_group' || (github.event_name == 'pull_request' && "
        "github.repository == 'ElevenID/marty-ui' && github.event.pull_request.head.repo.full_name == github.repository && "
        "github.event.pull_request.base.ref == 'main')) && needs.changes.outputs.shared_cold_images == 'true' && "
        "vars.PRIVATE_FORKS_ENABLED == 'true'"
    ),
}

# Exact recipe/context bytes; no caller-selected exemption.
DOCKER_FILE_ALTERNATES = {
    "services/Dockerfile.migrations": (
        "02e72816e89bbc36e4a6951e279680550c27fc8af5de3e6a926df9e36f0d2338",
        "b0d76e749499d3d0eb679fca2c72776c3e5324ee90ed8ca5b71fb9dd58e45a80",  # Reviewed standalone delegated-use migration crate.
        "369c96dba90841deca1cbba6f73c36b1cf24ccc5e3578269959f99669c5e83d4",  # Reviewed signed Ubuntu 26.04 build base.
        "e93f7ce8c855dd932696507e0007b82418e768ca05ed39b1bafd025d349313d2",  # Reviewed Ubuntu 26.04 runtime.
        "d829a866e1b0fccaa9f5ec70b84ba79d22791bc1f5406584fc6ae9ded09327db",  # Reviewed application source label argument.
        "3e7aa6d6c89b2cd93966b1eafd94930102ec2c55390d52cbe6d96c77abe93b4c",
        "782c9c5be7a391c233ac5c457c19e7967f851c455038ef66000534616732985a",
    ),
    RELEASE_SEED_WRAPPER: (RELEASE_SEED_WRAPPER_SHA256, RELEASE_SEED_LIFETIME_WRAPPER_SHA256),
    'services/Dockerfile': (
        RELEASE_SEED_RECIPE_SHA256,
        RELEASE_SMOKE_RECIPE_SHA256,
        RELEASE_FANOUT_RECIPE_SHA256,
        OID4VCGO_WORKER_RECIPE_SHA256,
        RELEASE_FANOUT_SEEDED_RECIPE_SHA256,
        RELEASE_FANOUT_PKI_RECIPE_SHA256,
        RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256,
        RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256,
        RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256,
        NARROW_COLD_PR_RECIPE_SHA256,
        SHARED_UBUNTU_COLD_RECIPE_SHA256,
        SELFHOST_PR_RECIPE_SHA256,
        COLD_PR_RECIPE_SHA256,
        PARALLEL_COLD_RECIPE_SHA256,
        "c98145961fc63c0a0b8e652c6add98d4c147b86247c4249071e127db7754135f",  # Reviewed signed Ubuntu 26.04 build base.
        "6432f69d980e83987dbb0ecabb0fce206f2ea0975e5d1a48765aeff0cb4f569a",  # Reviewed Ubuntu 26.04 runtime.
        "a5da168215939a2202a0deb01db9d78f1c671f7446d6eb365b7db071ff2bcc6b",  # Pinned cargo-chef and application source label.
        "ad5e55e71e92d1a9e82e1577ca3c019b1d2a3686f3d732efe1eeba1d6fb322ea",  # Private cold CI dependency build.
        '9d8fafa2d5ede7297a954b788b368d19e0ca6e80c2a09238266ca1e4cda46721',  # Pinned cargo-chef release binary.
        "980d002d0477df044507be57e4c2635eba476873ab37e01a4e02afc9389f4671",  # Reviewed application source label argument.
        '4274f3ef5c7661d11899aa0ed033d8c07b5daf6ca48164412aaca1eaaa1355dd',
        '1de631484400e92d58b87f93f57b5abbd3e902dfe7ed7c2f27d5a6dcee14e5bc',
        # Independently reviewed native feature binaries; fetch boundary unchanged.
        'dca5ba4106b4058d8c360fd87fa3c4a862989b3fbf4f9e27070cd0b7fda6833e',
    ),
    'rust/services/Dockerfile.ci': (
        OID4VCGO_WORKER_CI_RECIPE_SHA256,
        OID4VCGO_FLOW_CI_RECIPE_SHA256,
        OID4VCGO_POLICY_CI_RECIPE_SHA256,
        "0ab0a09bbf0616774200579ffee4f71be65645838683d6941ec55effd327a845",
        "516c95f70c1a3779441aa40301ccc9d78e95af03ffa22ac2b473096451d56ff2",  # Reviewed signed Ubuntu 26.04 build base.
        "2bed94897eadafd70440a5124ad6d91d70589412297ca06aab5ab93b51a66f5a",  # Reviewed Ubuntu 26.04 runtime.
        '770582c066aa6b2d25d9f43fdc1f3f6f3acac8eb0b521399544ecf9d8bca97bb',  # Pinned cargo-chef release binary.
        '7321a858f3e09c472ccd22d91ccc82dbf189f382eb3cbe05fc3a4650b436e137',
    ),
    'services/Dockerfile.dockerignore': (
        OID4VCGO_WORKER_CONTEXT_SHA256,
        RELEASE_FANOUT_PKI_CONTEXT_SHA256,
        RELEASE_CHAINED_PKI_WORKER_CONTEXT_SHA256,
        '5a5c3b6aaff1177dc2ff56c6a9954b3eff0b3e26885333a203c7e5a49bc353ef',  # Exact cfg(test) delegated command source exclusion.
        'affab88b0b8ad5c1ce4afe516c53d8288cc6cb52eba123744527632a4fad232a',
    ),
    'services/Dockerfile.migrations.dockerignore': (
        '8baa1195249fcc08168e5dff48af9e4c8f7bf996555adf59e9599ee741b3d6cc',  # Exact cfg(test) delegated command source exclusion.
        '49c4641b787b3fa7a1b57af9f39e588625b424da5945c92f3f4523894c9ddc2f',
        '34b5595a059971b3f88aec033e2a421149ebfaf5219440914ec0212b526b19ee',
        'a4657728c1cf90026a14268e8bf447e17c3caed8eb6d1406dc1ef4a359291e88',
        '0512510558ce407cf138d304a60a528d9bb0de70bea90706dbbf63cba2c3332d',
        '37017e7ed1fffdd49e4e83c6213fb1c471768ae0377ca1c53bfe7877b6a986e5',
        # Two additional acceptance-only sources are excluded from the context.
        '62ed72abfed63a091f115428e7dc1bd3cbcb621a9d13018b7f830cc476f42eba',
    ),
    'rust/services/Dockerfile.ci.dockerignore': (
        OID4VCGO_WORKER_CI_CONTEXT_SHA256,
        '7a9e68bc7c06db5c61ec32f4c283960977ac0597cf3ef61cc9b06574d37959b6',  # Exact cfg(test) delegated command source exclusion.
        'd5e6ec358829182d6be892c41e87335e9b0dce5cde37b69d29f88adb1454d8cd',
    ),
}
PRODUCT_IMAGE_HELPER = "scripts/product_image_build.py"
PRODUCT_PLAN = "scripts/product_package_plan.py"
# Paired application-rename inputs reviewed at marty-ui 18790e079.
PRODUCT_RENAME_HELPER_SHA256 = "f81ccba3aac84620f607edcb85e32d322efd24d76af291e602c35faedf2b88b1"
PRODUCT_NIGHTLY_RENAME_HELPER_SHA256 = "7f1b4fec36b2441c2c6da4ccc13efe6bec370d06dfbb5560e63f46f38bb9706f"
# marty-ui 50007b599 carries the validated producer into plan regeneration.
PRODUCT_SOURCE_LABEL_HELPER_SHA256 = "a2ee274582be1d2c6645f75f8534ed190e86e849503bcf8d187310547c330403"
# Reviewed cold-build input for private services recipes.
PRODUCT_COLD_SERVICES_HELPER_SHA256 = "c85a0596d8f43787c35bc68a4ddfa79fae54f4807e57d9bf9bd78ebe73180db7"
PRODUCT_RENAME_PLAN_SHA256 = "9e10ad61180ef0f4aa36243e772641d8b60e2261c1d0be92b34764b2493c667a"
# marty-ui #2215 uses the frozen public Application profile for Console.
PRODUCT_PUBLIC_CONSOLE_PLAN_SHA256 = "e79ca7955f73bce11b5c84d20c52c589c774a9c26a44857dc4ee99b5111ec7c4"
PRODUCT_FILES = {
    ".github/actions/build-product-image/action.yml": "564ae35eb529c2d8a3da784b6d86d1bbca99e28469c141c633f84b0c092993c0",
    PRODUCT_IMAGE_HELPER: "0342f2367082e4b07dbb9e4d6eaa2ec435cebe60a23b6d635009aa960a57b63e",
}
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.S)
SECRET_CONTEXT = re.compile(r"\bsecrets\b", re.I)
STATUS_FUNCTION = re.compile(r"\b(?:always|failure|cancelled|success)\s*\(", re.I)
PROTECTED_ENV = {"GITHUB_EVENT_NAME", "GITHUB_EVENT_PATH", "GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "GITHUB_REF", "GITHUB_SHA", "GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR", "GITHUB_WORKSPACE", "RUNNER_TEMP"}
# Exact reviewed definition and its actual protected-main merge, never a
# caller-selected reusable ref. Runtime event/helper checks remain in the callee.
NATIVE_FLUTTER_DEFINITION = ".github/workflows/quality-flutter.yml"
NATIVE_FLUTTER_DEFINITION_SHA256 = "861fc0b37799b68435e35ef0ef0c8fb2849c341a1b55d7733ec646e4710754a3"
NATIVE_FLUTTER_CALLEE = "ElevenID/.github/" + NATIVE_FLUTTER_DEFINITION + "@bf660ca444c40b260b413d599f6504d4324227e8"
NATIVE_FLUTTER_CALLER = ".github/workflows/code-quality.yml"
NATIVE_FLUTTER_INPUTS = {
    "flutter-version": "3.44.6",
    "working-directory": ".",
    "test-command": "flutter test --coverage",
    "build-command": "flutter build apk --debug --flavor netknights -t lib/main_document.dart",
    "android-api-level": "36",
    "native-rust-bridge": "true",
}

# Main-only publisher: whole workflow and transitive credential-bearing code,
# recipes and fixed bundle data. Text hashes normalize CRLF for Windows review.
RESTRICTED_PUBLISHER = ".github/workflows/publish-restricted-rust-probe-runtime.yml"
RESTRICTED_PUBLISHER_FILES = {
    '.github/workflows/publish-restricted-rust-probe-runtime.yml': '4207ab8e7bb157721f689af34aaf141dc862fcc3145982acbbfd4e2f2f36a7d6',
    'scripts/rust_runtime_source_fetch.py': '691dada7dc0b49270b0a68aec441e59411fe51b563c59e44ca2c655d4bfab79a',
    'scripts/rust_runtime_bundle.py': '13892d2cbaa7fc48a8ec196809e6eae474a30cc6a2841ef94939a84bc3c09cc6',
    'scripts/feature_regression_observation_runner.py': '9cba6fe6e9103719f5a6ac24704549901372c99f6ebcdc0bddb410ee5215373d',
    'runtime/rust-cargo/restricted-public-observations.json': 'e852ea1dacd0c13cc2429d9d7c5d803232d1c5a95eddf9c425cf3f3bc61ff9d6',
    'scripts/rust_runtime_source_access.py': '7d87c3f9fc06e472666d59d0a582782ca8087563566bf2f421d8c49a27712969',
    'scripts/rust_runtime_registry.py': '64f5b79413fcce7cafb651364324925530f4e6eb688e63ba6dd6e7d23b2390f9',
    'scripts/rust_runtime_publication.py': '3e65ba8d1ee3f04dca53fbd583db904ef03625fe6485e3934f1963c7f29db5ba',
    'runtime/rust-cargo/bundles.json': 'e7a4655865456eba2eb7bcf1a128828e61163779d691eabea8d48630e4755fb0',
    'runtime/rust-cargo/Dockerfile.restricted': '8642bbeadc4163ec15e3c02e16ceb0e604e2550979c498fc3ea97177b46a7de9',
    'runtime/rust-cargo/Dockerfile.restricted.dockerignore': 'aa8ab9f5dc030bd71ecfd108dcb2215a51292356bb49562a31daf3c29aa528a5',
    'runtime/rust-cargo/Dockerfile.evidence': 'd0a02b08c8c65d16e0710a798970adba09ddd3c7c48c2786b70c927eef0e042d',
    'runtime/rust-cargo/run-rust-probe': '8c7f2863e811cab5d41ab047c33205b87edbda2bf98aa17130383439cd8df96b',
}
RESTRICTED_SCRIPT_NAMES = {
    "dependency_health.py", "feature_regression_observation_runner.py",
    "feature_regression_review.py", "prune_local_evidence.py",
    "rust_runtime_bundle.py", "rust_runtime_publication.py",
    "rust_runtime_registry.py", "rust_runtime_source_access.py",
    "rust_runtime_source_fetch.py", "workflow_policy.py",
}


class WorkflowLoader(yaml.BaseLoader):
    """Keep Actions' `on` key a string and reject ambiguous duplicate mappings."""


def unique_mapping(loader: WorkflowLoader, node: yaml.MappingNode) -> dict:
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node)
        if not isinstance(key, str) or key in result:
            raise ValueError("workflow contains a duplicate or non-string mapping key")
        result[key] = loader.construct_object(value_node)
    return result


WorkflowLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping)


def secret_values(value: object, prefix: tuple = ()) -> list[tuple[tuple, str]]:
    if isinstance(value, dict):
        return [item for key, child in value.items() for item in secret_values(child, prefix + (key,))]
    if isinstance(value, list):
        return [item for index, child in enumerate(value) for item in secret_values(child, prefix + (index,))]
    if isinstance(value, str) and any(SECRET_CONTEXT.search(part) for part in EXPRESSION.findall(value)):
        return [(prefix, value)]
    return []


def validate_reader_expressions(value: object, prefix: tuple = ()) -> None:
    """The reader's step environment must not flow into names, labels, or outputs."""
    if isinstance(value, dict):
        for key, child in value.items():
            validate_reader_expressions(child, prefix + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            validate_reader_expressions(child, prefix + (index,))
    elif isinstance(value, str):
        for expression in EXPRESSION.findall(value):
            if re.search(r"\benv\b", expression, re.I):
                require(prefix == ("with", "outputs") and expression.strip() in {"env.SERVICES_IMAGE", "env.MIGRATIONS_IMAGE"}, "reader environment must not be disclosed through other step expressions")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def reviewed_file(root: Path, relative: str, digest: str, *, approved_alternates: tuple[str, ...] = ()) -> str:
    path = root / relative
    require(path.is_file() and not path.is_symlink(), f"reviewed file missing: {relative}")
    require(path.resolve().is_relative_to(root.resolve()), "reviewed file escapes repository")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    require(actual in (digest, *approved_alternates), f"reviewed file changed: {relative}")
    return actual


def normal_step(step: dict) -> None:
    require(step.get("continue-on-error", "false") in (False, "false"), "reader/trust step ignores failure")
    require(not STATUS_FUNCTION.search(str(step.get("if", ""))), "reader/trust step overrides normal success ordering")
    require(not (PROTECTED_ENV & set(step.get("env", {}))), "reader/trust step overrides trusted runner context")


def helper_path(value: str) -> str:
    return value.replace("${RUNNER_TEMP}", "$RUNNER_TEMP")


def check_program(step: dict, repository: str) -> str:
    normal_step(step)
    require(not step.get("env") and not secret_values(step), "trust check receives credentials or custom environment")
    require(step.get("shell") == "bash", "trust check must use fail-fast bash")
    require(step.get("working-directory") == "${{ github.workspace }}", "trust check must run from the workspace")
    require(
        step.get("if") in CONDITIONS
        or (repository == "ElevenID/marty-verifier"
            and step.get("if") in {VERIFIER_MATRIX_TRUST, VERIFIER_AUDIT_TRUST}),
        "trust check has an unreviewed condition",
    )
    lines = str(step.get("run", "")).strip().splitlines()
    if repository == "ElevenID/marty-core" and len(lines) == 2:
        require(lines.pop() == "printf '%s\\n' 'RUSTC_WRAPPER=' 'SCCACHE_GHA_ENABLED=false' >> \"$GITHUB_ENV\"", "unreviewed trust-check tail")
    if repository == "ElevenID/marty-ui" and len(lines) == 2:
        require(lines.pop(0) == 'cp ".github/scripts/private-forks.py" "$RUNNER_TEMP/marty-private-forks.py"', "unreviewed helper copy")
    require(len(lines) == 1, "trust check must only run the reviewed checker")
    command = shlex.split(lines[0])
    require(len(command) == 3 and command[0] in {"python", "python3"} and command[2] == "check", "invalid trust-check command")
    path = helper_path(command[1])
    require(path in HELPER_PATHS[repository], "trust check uses an unreviewed helper path")
    return path


def host_fetch(
    step: dict, repository: str, *, workflow_path: str | None,
    job_name: str, job: dict, helper_digest: str, root: Path, step_index: int,
) -> tuple[str, str]:
    require(step.get("env") == {TOKEN: DIRECT}, "host reader must be the sole fetch-step environment value")
    require(step.get("shell") == "bash" and not step.get("uses"), "host reader is only allowed in the fetch command")
    activation = step.get("if")
    require(activation in CONDITIONS or activation in VERIFIER_FETCHES or activation in {VERIFIER_AUDIT_TRUST, CREDENTIALS_FULL_FETCH, CREDENTIALS_WASM_FETCH, CORE_AFFECTED_FETCH}, "fetch has an unreviewed activation condition")
    require(step.get("working-directory", "${{ github.workspace }}") == "${{ github.workspace }}", "fetch must run from the workspace")
    command = shlex.split(str(step.get("run", "")))
    require(len(command) >= 3 and command[0] in {"python", "python3"}, "reader is not used by the reviewed fetch helper")
    path = helper_path(command[1])
    require(path in HELPER_PATHS[repository], "fetch uses an unreviewed helper path")
    require(command[2] in {"fetch", "update-core"}, "reader may not be used by compilation, tests, or arbitrary commands")
    args = command[3:]
    if activation == CORE_AFFECTED_FETCH:
        require(
            repository == "ElevenID/marty-core"
            and workflow_path == ".github/workflows/ci.yml"
            and job_name == "affected-tests"
            and job.get("runs-on") == "ubuntu-26.04"
            and job.get("strategy", {}).get("matrix") == {"check": ["workspace", "security-and-benchmarks"]}
            and helper_digest == CORE_HOST_FETCH_HELPER_SHA256
            and str(step.get("run", "")).strip() == "python " + HELPER + " fetch --target host-tuple",
            "unreviewed Core affected-test scoped fetch",
        )
        reviewed_file(root, CORE_AFFECTED_SCOPE_PATH, CORE_AFFECTED_SCOPE_SHA256)
        earlier = job.get("steps", [])[:step_index]
        require([item for item in earlier if item.get("id") == "affected"] == [CORE_AFFECTED_SCOPE_STEP],
                "Core affected fetch requires the exact preceding offline classifier")
        return path, activation
    if activation in VERIFIER_FETCHES:
        require(
            repository == "ElevenID/marty-verifier"
            and workflow_path == ".github/workflows/ci.yml"
            and job_name == "test-rust"
            and job.get("runs-on") == "ubuntu-26.04"
            and job.get("strategy", {}).get("matrix") == {"task": ["tests", "clippy", "portable"]}
            and helper_digest == CORE_HOST_FETCH_HELPER_SHA256
            and str(step.get("run", "")).strip() == VERIFIER_FETCHES[activation],
            "unreviewed Verifier scoped native fetch",
        )
        reviewed_file(root, VERIFIER_SCOPE_PATH, VERIFIER_SCOPE_SHA256)
        earlier = job.get("steps", [])[:step_index]
        scope_steps = [item for item in earlier if item.get("id") == "scope"]
        require(scope_steps == [VERIFIER_SCOPE_STEP], "Verifier scoped fetch requires the exact preceding classifier")
        return path, activation
    if activation == VERIFIER_AUDIT_TRUST:
        require(
            repository == "ElevenID/marty-verifier"
            and workflow_path == ".github/workflows/ci.yml"
            and job_name == "security"
            and job.get("runs-on") == "ubuntu-26.04"
            and job.get("strategy", {}).get("matrix") is None
            and helper_digest == CORE_HOST_FETCH_HELPER_SHA256
            and str(step.get("run", "")).strip() == VERIFIER_FETCH_COMMAND,
            "unreviewed Verifier scoped dependency audit",
        )
        reviewed_file(root, VERIFIER_SCOPE_PATH, VERIFIER_SCOPE_SHA256)
        earlier = job.get("steps", [])[:step_index]
        require([item for item in earlier if item.get("id") == "scope"] == [VERIFIER_SCOPE_STEP],
                "Verifier scoped audit requires the exact preceding classifier")
        return path, activation
    if activation in {CREDENTIALS_FULL_FETCH, CREDENTIALS_WASM_FETCH}:
        expected = CREDENTIALS_SCOPED_FETCHES.get(job_name)
        require(
            repository == "ElevenID/marty-credentials"
            and workflow_path == ".github/workflows/ci.yml"
            and helper_digest == CORE_HOST_FETCH_HELPER_SHA256
            and expected is not None and activation == expected[0]
            and str(step.get("run", "")).strip() in expected[1],
            "unreviewed Credentials scoped fetch",
        )
        require(
            (job_name == "test-rust"
             and job.get("runs-on") == "${{ matrix.os }}"
             and job.get("strategy", {}).get("matrix") == {"os": ["ubuntu-26.04"], "task": ["tests", "clippy"]})
            or (job_name != "test-rust" and job.get("runs-on") == "ubuntu-26.04"
                and job.get("strategy", {}).get("matrix") is None),
            "unreviewed Credentials scoped runner or matrix",
        )
        reviewed_file(root, CREDENTIALS_SCOPE_PATH, CREDENTIALS_SCOPE_SHA256)
        earlier = job.get("steps", [])[:step_index]
        scope_steps = [item for item in earlier if item.get("id") == "scope"]
        require(scope_steps == [CREDENTIALS_SCOPE_STEP],
                "Credentials scoped fetch requires the exact preceding classifier")
        return path, activation
    if "--target" in args:
        # Restrict target arguments to exact credential-bearing commands in
        # source-reviewed native CI jobs. No arbitrary target or manifest.
        run = str(step.get("run", "")).strip()
        approved = False
        if repository == "ElevenID/marty-core":
            prefix = "python .github/scripts/private-forks.py fetch"
            matrix = job.get("strategy", {}).get("matrix")
            if job_name in CORE_HOST_FETCH_JOBS:
                approved = run == prefix + " --target host-tuple"
            elif job_name == "feature-matrix":
                approved = (
                    matrix == {"shard": ["crates", "protocols", "verification"]}
                    and run == prefix + " --target host-tuple"
                )
            elif job_name == "feature-combinations":
                approved = matrix is None and run == prefix + " --target host-tuple"
            elif job_name == "rust-lint-compat":
                approved = (
                    matrix == {"check": ["workspace", "trust-lists"]}
                    and run == prefix + " --manifest-path Cargo.toml --manifest-path examples/offline-chain-headless/Cargo.toml --target host-tuple"
                )
            elif job_name in CORE_WASM_FETCH_JOBS:
                approved = (
                    matrix is None
                    and run == prefix + " --target host-tuple --target wasm32-unknown-unknown"
                )
            approved = approved and job.get("runs-on") == "ubuntu-26.04"
        elif repository == "ElevenID/marty-ui":
            prefix = 'python3 ".github/scripts/private-forks.py" fetch --manifest-path '
            if job_name in APPLICATION_HOST_FETCH_MANIFESTS:
                manifest = APPLICATION_HOST_FETCH_MANIFESTS[job_name]
                approved = (
                    job.get("runs-on") == "ubuntu-26.04"
                    and run == prefix + f'"{manifest}" --target host-tuple'
                )
            elif job_name == "test-native-operator":
                approved = (
                    job.get("runs-on") == "${{ matrix.runner }}"
                    and job.get("strategy", {}).get("matrix") == APPLICATION_NATIVE_FETCH_MATRIX
                    and run == prefix + '"rust/Cargo.toml" --target host-tuple --target x86_64-unknown-linux-musl'
                )
        require(
            approved
            and workflow_path == ".github/workflows/ci.yml"
            and helper_digest == CORE_HOST_FETCH_HELPER_SHA256
            and step.get("if") == FLAG,
            "unreviewed target-scoped host fetch",
        )
        return path, step["if"]
    require(len(args) % 2 == 0, "invalid fetch arguments")
    packages = []
    for option, value in zip(args[::2], args[1::2]):
        if option == "--manifest-path":
            require(re.fullmatch(r"(?:\$GITHUB_WORKSPACE/)?(?:[A-Za-z0-9_.-]+/)*Cargo\.toml", value) is not None and ".." not in value.split("/"), "manifest must be a fixed workspace Cargo.toml")
        elif option == "--package" and command[2] == "update-core":
            packages.append(value)
        else:
            raise ValueError("unreviewed fetch argument")
    if command[2] == "update-core":
        require(repository == "ElevenID/marty-verifier" and len(packages) == 6 and set(packages) == CORE_PACKAGES, "update-core must retain the reviewed six public packages")
    return path, step["if"]


def docker_fetch(
    root: Path, step: dict, job: dict, repository: str, *, workflow_path: str | None
) -> tuple[str, str]:
    require(repository == "ElevenID/marty-ui", "BuildKit reader is only reviewed for the UI consumer")
    require(not step.get("run") and step.get("uses") in {BUILD_ACTION, PRODUCT_ACTION}, "unreviewed reader action")
    for path, digest in DOCKER_FILES.items():
        # Every alternate is independently reviewed and bound to one path.
        # Original approvals and the source-reader checks remain in force.
        alternates = DOCKER_FILE_ALTERNATES.get(path, ())
        actual = reviewed_file(root, path, digest, approved_alternates=alternates)
        # New public packaging inputs are paired to the reviewed, isolated
        # Go stage. The private-reader/base-image approval remains mandatory.
        if actual == OID4VCGO_WORKER_RECIPE_SHA256:
            reviewed_file(root, "services/Dockerfile.dockerignore", OID4VCGO_WORKER_CONTEXT_SHA256)
            reviewed_file(root, "scripts/install-oid4vcgo-go-toolchain.sh", OID4VCGO_WORKER_INSTALLER_SHA256)
        elif actual in {RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256}:
            reviewed_file(root, "services/Dockerfile.dockerignore", RELEASE_CHAINED_PKI_WORKER_CONTEXT_SHA256)
            reviewed_file(root, "scripts/install-oid4vcgo-go-toolchain.sh", OID4VCGO_WORKER_INSTALLER_SHA256)
        elif actual in {OID4VCGO_WORKER_CI_RECIPE_SHA256, OID4VCGO_FLOW_CI_RECIPE_SHA256, OID4VCGO_POLICY_CI_RECIPE_SHA256}:
            reviewed_file(root, "rust/services/Dockerfile.ci.dockerignore", OID4VCGO_WORKER_CI_CONTEXT_SHA256)
            reviewed_file(root, "scripts/install-oid4vcgo-go-toolchain.sh", OID4VCGO_WORKER_INSTALLER_SHA256)
        if path == RELEASE_SEED_WRAPPER and actual in {RELEASE_SEED_WRAPPER_SHA256, RELEASE_SEED_LIFETIME_WRAPPER_SHA256}:
            reviewed_file(root, "services/Dockerfile", RELEASE_SEED_RECIPE_SHA256,
                          approved_alternates=(RELEASE_SMOKE_RECIPE_SHA256, RELEASE_FANOUT_RECIPE_SHA256, OID4VCGO_WORKER_RECIPE_SHA256, RELEASE_FANOUT_SEEDED_RECIPE_SHA256, RELEASE_FANOUT_PKI_RECIPE_SHA256, RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256))
        if path == "services/Dockerfile":
            seed_scripts = {
                RELEASE_SEED_RECIPE_SHA256: NARROW_COLD_PR_SCRIPT_SHA256,
                RELEASE_SMOKE_RECIPE_SHA256: RELEASE_SMOKE_SCRIPT_SHA256,
                RELEASE_FANOUT_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                OID4VCGO_WORKER_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                RELEASE_FANOUT_SEEDED_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                RELEASE_FANOUT_PKI_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
                RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256: RELEASE_FANOUT_SCRIPT_SHA256,
            }
            if actual in seed_scripts:
                reviewed_file(root, RELEASE_SEED_WRAPPER, RELEASE_SEED_WRAPPER_SHA256,
                              approved_alternates=(RELEASE_SEED_LIFETIME_WRAPPER_SHA256,))
                reviewed_file(root, RELEASE_SEED_READER, RELEASE_SEED_READER_SHA256,
                              approved_alternates=(RELEASE_SEED_ALIGNED_READER_SHA256,))
                reviewed_file(root, SELFHOST_PR_SCRIPT, seed_scripts[actual])
                if actual in {RELEASE_FANOUT_PKI_RECIPE_SHA256, RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256}:
                    reviewed_file(root, APPLICATION_PUBLIC_PKI_SEED, APPLICATION_PUBLIC_PKI_SEED_SHA256)
                    reviewed_file(root, APPLICATION_CONTAINER_PKI_SEED, APPLICATION_CONTAINER_PKI_SEED_SHA256)
                    context_digest = (RELEASE_CHAINED_PKI_WORKER_CONTEXT_SHA256
                                      if actual in {RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256}
                                      else RELEASE_FANOUT_PKI_CONTEXT_SHA256)
                    reviewed_file(root, "services/Dockerfile.dockerignore", context_digest)
            elif actual == NARROW_COLD_PR_RECIPE_SHA256:
                reviewed_file(root, SELFHOST_PR_SCRIPT, NARROW_COLD_PR_SCRIPT_SHA256)
            elif actual in {PARALLEL_COLD_RECIPE_SHA256, SHARED_UBUNTU_COLD_RECIPE_SHA256}:
                reviewed_file(root, SELFHOST_PR_SCRIPT, PARALLEL_COLD_SCRIPT_SHA256)
            elif actual in {SELFHOST_PR_RECIPE_SHA256, COLD_PR_RECIPE_SHA256}:
                reviewed_file(root, SELFHOST_PR_SCRIPT, SELFHOST_PR_SCRIPT_SHA256)
    values = step.get("with", {})
    if step["uses"] == PRODUCT_ACTION:
        require(not step.get("env"), "product reader may only use the dedicated action input")
        require(values.get("private-forks-read-token") == NATIVE_TOKEN, "product token must be limited to enabled native rows")
        require(values.get("private-forks-enabled") == "${{ " + NATIVE + " && 'true' || 'false' }}", "product reader activation differs")
        paired_helpers = (
            PRODUCT_RENAME_HELPER_SHA256,
            PRODUCT_NIGHTLY_RENAME_HELPER_SHA256,
            PRODUCT_SOURCE_LABEL_HELPER_SHA256,
            PRODUCT_COLD_SERVICES_HELPER_SHA256,
        )
        for path, digest in PRODUCT_FILES.items():
            alternates = paired_helpers if path == PRODUCT_IMAGE_HELPER else ()
            actual = reviewed_file(root, path, digest, approved_alternates=alternates)
            if path == PRODUCT_IMAGE_HELPER and actual in paired_helpers:
                approved_plans = (
                    (PRODUCT_PUBLIC_CONSOLE_PLAN_SHA256,)
                    if actual == PRODUCT_SOURCE_LABEL_HELPER_SHA256 else ()
                )
                reviewed_file(root, PRODUCT_PLAN, PRODUCT_RENAME_PLAN_SHA256, approved_alternates=approved_plans)
        return HELPER, NATIVE
    env = step.get("env", {})
    require(env.get(TOKEN) == CONDITIONAL and set(env) <= {TOKEN, "DOCKER_BUILD_RECORD_UPLOAD"}, "BuildKit reader must be scoped to its action environment")
    record = env.get("DOCKER_BUILD_RECORD_UPLOAD", job.get("env", {}).get("DOCKER_BUILD_RECORD_UPLOAD"))
    require(record in ("false", RECORD_VALUE), "private BuildKit records must not be exported")
    require(values.get("context") == "." and values.get("file") in DOCKER_FILES, "unreviewed Docker context or recipe")
    file = values["file"]
    require(file.endswith(("Dockerfile", "Dockerfile.migrations", "Dockerfile.ci")), "not a reviewed Dockerfile")
    target = values.get("target", "")
    if target == SELFHOST_PR_TARGET:
        require(
            file == "services/Dockerfile"
            and workflow_path == ".github/workflows/ci.yml"
            and step.get("id") == "public_selfhost_image"
            and step.get("if") in (
                "matrix.lane == 'selfhost'",
                "matrix.lane == 'selfhost' && steps.selfhost_service_build_input.outputs.donor == ''",
            )
            and values.get("load") == "true"
            and values.get("push") == "false"
            and values.get("tags") == "marty-selfhost-public:contract"
            and not values.get("outputs")
            and not values.get("cache-to"),
            "self-host PR target requires the reviewed local-only CI step",
        )
        reviewed_file(root, file, SELFHOST_PR_RECIPE_SHA256,
                      approved_alternates=(COLD_PR_RECIPE_SHA256, PARALLEL_COLD_RECIPE_SHA256,
                                           SHARED_UBUNTU_COLD_RECIPE_SHA256, NARROW_COLD_PR_RECIPE_SHA256,
                                           RELEASE_SEED_RECIPE_SHA256, RELEASE_SMOKE_RECIPE_SHA256,
                                             RELEASE_FANOUT_RECIPE_SHA256, OID4VCGO_WORKER_RECIPE_SHA256, RELEASE_FANOUT_SEEDED_RECIPE_SHA256, RELEASE_FANOUT_PKI_RECIPE_SHA256, RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256))
    elif target == COLD_PR_TARGET:
        require(
            file == "services/Dockerfile"
            and workflow_path == ".github/workflows/ci.yml"
            and step.get("id") == "shared_cold_donor"
            and step.get("if") == "needs.changes.outputs.shared_cold_images == 'true'"
            and env.get("DOCKER_BUILD_RECORD_UPLOAD") == "false"
            and values.get("platforms") == "linux/amd64"
            and values.get("outputs") == COLD_PR_OUTPUT
            and values.get("push") == "false"
            and values.get("provenance") == "false"
            and not any(values.get(key) for key in ("load", "tags", "cache-from", "cache-to", "labels", "sbom")),
            "cold PR export requires the reviewed local-only CI step",
        )
        reviewed_file(root, file, COLD_PR_RECIPE_SHA256, approved_alternates=(PARALLEL_COLD_RECIPE_SHA256,
                                           SHARED_UBUNTU_COLD_RECIPE_SHA256, NARROW_COLD_PR_RECIPE_SHA256,
                                           RELEASE_SEED_RECIPE_SHA256, RELEASE_SMOKE_RECIPE_SHA256,
                                             RELEASE_FANOUT_RECIPE_SHA256, OID4VCGO_WORKER_RECIPE_SHA256, RELEASE_FANOUT_SEEDED_RECIPE_SHA256, RELEASE_FANOUT_PKI_RECIPE_SHA256, RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256))
    else:
        runtime_targets = set(re.findall(r"^FROM runtime AS ([a-z_]+)$", (root / file).read_text(), re.M))
        require(target == "" or target in runtime_targets, "reader build may not export an intermediate source stage")
    require(not any(values.get(key) for key in ("secrets", "secret-files", "ssh")),
            "unreviewed Docker credential/context inputs")
    if values.get("build-contexts"):
        require(target == COLD_PR_TARGET and values["build-contexts"] == RELEASE_SEED_CONTEXT,
                "unreviewed Docker credential/context inputs")
        reviewed_file(root, "services/Dockerfile", RELEASE_SEED_RECIPE_SHA256,
                          approved_alternates=(RELEASE_SMOKE_RECIPE_SHA256, RELEASE_FANOUT_RECIPE_SHA256, OID4VCGO_WORKER_RECIPE_SHA256, RELEASE_FANOUT_SEEDED_RECIPE_SHA256, RELEASE_FANOUT_PKI_RECIPE_SHA256, RELEASE_CHAINED_PKI_WORKER_RECIPE_SHA256, RELEASE_PARALLEL_PKI_WORKER_RECIPE_SHA256, RELEASE_APPROVAL_SEEDED_PKI_WORKER_RECIPE_SHA256))
        steps = job.get("steps", [])
        restore = [item for item in steps if item.get("id") == RELEASE_SEED_RESTORE["id"]]
        require(len(restore) == 1 and restore[0] in (RELEASE_SEED_RESTORE, RELEASE_SEED_FIRST_PARTY_RESTORE)
                and steps.index(restore[0]) + 1 == steps.index(step),
                "release compiler context requires the preceding protected or first-party signed restore")
    bindings = set(str(values.get("secret-envs", "")).splitlines())
    require("private_forks_read_token=" + TOKEN in bindings, "missing dedicated fetch secret")
    require(bindings <= {"private_forks_read_token=" + TOKEN, "sccache_token=SCCACHE_GHA_RUNTIME_TOKEN", "sccache_url=SCCACHE_GHA_CACHE_URL", "sccache_mode=SCCACHE_GHA_RW_MODE"}, "unreviewed BuildKit secret bindings")
    args = str(values.get("build-args", "")).splitlines()
    mode_arguments = [line for line in args if line.partition("=")[0].strip() == "PRIVATE_FORKS_ENABLED"]
    require(mode_arguments == ["PRIVATE_FORKS_ENABLED=" + FLAG_VALUE], "Docker private mode must have one argument matching reader activation")
    require(not any(TOKEN in line or "secrets." in line for line in args), "reader may not be a Docker build argument")
    for key in ("cache-from", "cache-to"):
        value = values.get(key, "")
        require(value == "" or re.fullmatch(r"\$\{\{ vars\.PRIVATE_FORKS_ENABLED != 'true' && 'type=gha,[^'\n]+' \|\| '' \}\}", value) is not None, "private Docker cache export/import is prohibited")
    return HELPER, FLAG


def validate_verifier_public_pki_seed(
    root: Path, workflow_path: str | None, job_name: str, job: dict, index: int,
) -> None:
    steps = job["steps"]
    if job_name == "test-rust":
        guard = VERIFIER_MATRIX_TRUST
        readers = VERIFIER_FETCHES
        matrix = {"task": ["tests", "clippy", "portable"]}
        toolchain_guard = "steps.scope.outputs.mode == 'full'"
    elif job_name == "security":
        guard = VERIFIER_AUDIT_TRUST
        readers = {guard: VERIFIER_FETCH_COMMAND}
        matrix = None
        toolchain_guard = guard.removeprefix(FLAG + " && ")
        toolchain_guard = toolchain_guard.removeprefix("(").removesuffix(")")
    else:
        raise ValueError("unreviewed Verifier PKI seed job")
    require(
        workflow_path == ".github/workflows/ci.yml"
        and job.get("runs-on") == "ubuntu-26.04"
        and job.get("strategy", {}).get("matrix") == matrix
        and steps[index] == dict(CORE_PUBLIC_PKI_SEED_STEP, **{"if": guard}),
        "unreviewed Verifier PKI seed step",
    )
    earlier = steps[:index]
    require(
        [step for step in earlier if step.get("id") == "scope"] == [VERIFIER_SCOPE_STEP]
        and [step for step in earlier if str(step.get("uses", "")).startswith("dtolnay/rust-toolchain@")] == [{
            "uses": "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4",
            "if": toolchain_guard, "with": {"toolchain": "1.97.1"},
        }],
        "Verifier PKI seed requires its exact classifier and pinned Cargo",
    )
    next_readers = steps[index + 1:index + 1 + len(readers)]
    require(
        len(next_readers) == len(readers)
        and [(step.get("if"), step.get("run")) for step in next_readers] == list(readers.items())
        and all(step.get("env") == {TOKEN: DIRECT} for step in next_readers),
        "Verifier PKI seed must immediately precede the exact reviewed readers",
    )
    reviewed_file(root, VERIFIER_SCOPE_PATH, VERIFIER_SCOPE_SHA256)
    reviewed_file(root, CORE_PUBLIC_PKI_SEED, VERIFIER_PUBLIC_PKI_SEED_SHA256)


def validate_public_pki_seed(
    root: Path, repository: str, workflow_path: str | None, job_name: str, job: dict,
) -> None:
    steps = job.get("steps", [])
    for index, step in enumerate(steps):
        if (CORE_PUBLIC_PKI_SEED not in str(step.get("run", ""))
                and step.get("name") != CORE_PUBLIC_PKI_SEED_STEP["name"]):
            continue
        if repository == "ElevenID/marty-verifier":
            validate_verifier_public_pki_seed(root, workflow_path, job_name, job, index)
            continue
        scoped = job_name == "affected-tests" and step == CORE_AFFECTED_SEED_STEP
        require(
            repository == "ElevenID/marty-core"
            and workflow_path == ".github/workflows/ci.yml"
            and job_name in CORE_PUBLIC_PKI_SEED_JOBS
            and job.get("runs-on") == "ubuntu-26.04"
            and (step == CORE_PUBLIC_PKI_SEED_STEP or scoped),
            "unreviewed public PKI seed step",
        )
        toolchain_index = index - (2 if scoped else 1)
        if scoped:
            require(index >= 2 and steps[index - 1] == CORE_AFFECTED_SCOPE_STEP,
                    "scoped PKI seed requires the reviewed offline classifier")
            reviewed_file(root, CORE_AFFECTED_SCOPE_PATH, CORE_AFFECTED_SCOPE_SHA256)
        require(
            toolchain_index >= 0 and index + 1 < len(steps)
            and steps[toolchain_index].get("uses") == "dtolnay/rust-toolchain@4cda84d5c5c54efe2404f9d843567869ab1699d4"
            and steps[toolchain_index].get("with", {}).get("toolchain") == "1.97.1"
            and steps[index + 1].get("if") == (CORE_AFFECTED_FETCH if scoped else FLAG)
            and steps[index + 1].get("env") == {TOKEN: DIRECT}
            and str(steps[index + 1].get("run", "")).startswith("python " + HELPER + " fetch "),
            "public PKI seed must immediately follow pinned Cargo and precede the reviewed reader",
        )
        reviewed_file(root, CORE_PUBLIC_PKI_SEED, CORE_PUBLIC_PKI_SEED_SHA256)


def validate_application_public_pki_seed(
    root: Path, repository: str, repository_id: str | None,
    workflow_path: str | None, job_name: str, job: dict,
) -> None:
    steps = job.get("steps", [])
    for index, step in enumerate(steps):
        if (APPLICATION_PUBLIC_PKI_SEED not in str(step.get("run", ""))
                and step.get("name") != APPLICATION_PUBLIC_PKI_SEED_NAME):
            continue
        lock = APPLICATION_PUBLIC_PKI_SEED_LOCKS.get(job_name)
        guard = FLAG
        reader = None
        codeql = job_name == "analyze-rust" and workflow_path == APPLICATION_CODEQL_PKI_WORKFLOW
        if codeql:
            lock = "rust/Cargo.lock"
            guard, reader = APPLICATION_CODEQL_PKI_GUARD, '"rust/Cargo.toml"'
        elif job_name in APPLICATION_PUBLIC_PKI_EXTENDED_READERS:
            lock = "rust/Cargo.lock"
            guard, reader = APPLICATION_PUBLIC_PKI_EXTENDED_READERS[job_name]
        qualified_runner = job.get("runs-on") == "ubuntu-26.04"
        if job_name == "test-native-operator":
            qualified_runner = (
                job.get("runs-on") == "${{ matrix.runner }}"
                and job.get("strategy", {}).get("matrix") == APPLICATION_NATIVE_FETCH_MATRIX
            )
        require(
            repository in {"ElevenID/marty-ui", "ElevenID/application"}
            and repository_id == APPLICATION_RENAME_ID
            and (workflow_path == ".github/workflows/ci.yml" or codeql)
            and qualified_runner
            and lock is not None
            and step == {
                "name": APPLICATION_PUBLIC_PKI_SEED_NAME,
                "if": guard, "shell": "bash",
                "working-directory": "${{ github.workspace }}",
                "run": "python3 -I " + APPLICATION_PUBLIC_PKI_SEED + " --lock " + lock,
            },
            "unreviewed Application public PKI seed step",
        )
        if reader is None:
            manifest = lock.removesuffix("Cargo.lock") + "Cargo.toml"
            reader = f'"{manifest}" --target host-tuple'
        require(
            index >= 1 and index + 1 < len(steps)
            and steps[index - 1].get("uses") == "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8"
            and steps[index - 1].get("with", {}).get("toolchain") == "1.95.0"
            and steps[index + 1].get("if") == guard
            and steps[index + 1].get("env") == {TOKEN: DIRECT}
            and str(steps[index + 1].get("run", "")) == f'python3 "{HELPER}" fetch --manifest-path {reader}',
            "Application public PKI seed must immediately follow pinned Cargo and precede the exact locked reader",
        )
        if codeql:
            require(
                steps[index - 1] == {
                    "uses": "dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8",
                    "if": guard, "with": {"toolchain": "1.95.0"},
                }
                and steps[index + 1] == {
                    "name": "Fetch locked private fork dependencies",
                    "if": guard, "shell": "bash",
                    "working-directory": "${{ github.workspace }}",
                    "env": {TOKEN: DIRECT},
                    "run": f'python3 "{HELPER}" fetch --manifest-path {reader}',
                },
                "Application CodeQL PKI seed must retain the exact scoped toolchain and reader",
            )
        reviewed_file(root, APPLICATION_PUBLIC_PKI_SEED, APPLICATION_PUBLIC_PKI_SEED_SHA256)


def workflow_secret_findings(
    root: Path, content: str, repository: str, *, workflow_path: str | None = None,
    repository_id: str | None = None,
) -> list[str]:
    """Return structural policy findings, never execute helpers from the tree."""
    try:
        document = yaml.load(content, Loader=WorkflowLoader)
        require(isinstance(document, dict), "workflow must be a mapping")
        events = document.get("on", {})
        events = {events} if isinstance(events, str) else set(events or [])
        if repository == "ElevenID/.github" and workflow_path == RESTRICTED_PUBLISHER:
            require(events == {"workflow_call"}, "restricted publisher must only accept the reviewed reusable call")
            require(bool(RESTRICTED_PUBLISHER_FILES), "restricted publisher has no reviewed closure")
            for relative, digest in RESTRICTED_PUBLISHER_FILES.items():
                path = root / relative
                require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root.resolve()), "restricted publisher input must be a regular in-tree file")
                normalized = path.read_text(encoding="utf-8").replace("\r\n", "\n")
                require(hashlib.sha256(normalized.encode("utf-8")).hexdigest() == digest, "unreviewed restricted publisher input")
                if relative == RESTRICTED_PUBLISHER:
                    require(normalized == content.replace("\r\n", "\n"), "restricted publisher definition source differs")
            # Direct script execution avoids repository-root module lookup.
            # Reject new sibling modules/packages that could shadow stdlib or
            # reviewed imports before a credential-bearing helper starts.
            scripts = root / "scripts"
            require({path.name for path in scripts.iterdir()} == RESTRICTED_SCRIPT_NAMES,
                    "restricted publisher script namespace changed")
            require(all(not (scripts / name).is_symlink() and (scripts / name).is_file() for name in RESTRICTED_SCRIPT_NAMES),
                    "restricted publisher script namespace contains a link or directory")
            return []
        if repository == "ElevenID/.github" and workflow_path == NATIVE_FLUTTER_DEFINITION:
            normalized = content.replace("\r\n", "\n")
            require(events == {"workflow_call"}, "native Flutter definition must only be reusable")
            path = root / NATIVE_FLUTTER_DEFINITION
            require(path.is_file() and not path.is_symlink(), "native Flutter definition must be a regular file")
            require(path.read_text(encoding="utf-8").replace("\r\n", "\n") == normalized, "native Flutter definition source differs")
            require(
                hashlib.sha256(normalized.encode("utf-8")).hexdigest() == NATIVE_FLUTTER_DEFINITION_SHA256,
                "unreviewed native Flutter reusable definition",
            )
            return []
        references = secret_values(document)
        fork_workflow = "pull_request" in events
        readers = [(path, value) for path, value in references if TOKEN in value]
        jobs = document.get("jobs", {})
        for job_name, job in jobs.items():
            validate_public_pki_seed(root, repository, workflow_path, job_name, job)
            validate_application_public_pki_seed(root, repository, repository_id, workflow_path, job_name, job)
        for job in jobs.values():
            require(job.get("secrets") != "inherit", "implicit reusable secret inheritance is not a reviewed source reader")
        for scope in (document, *jobs.values()):
            require(TOKEN not in scope.get("env", {}), "source reader must not be a workflow/job environment variable")
        for job in jobs.values():
            for step in job.get("steps", []):
                declares_reader = TOKEN in step.get("env", {}) or "private-forks-read-token" in step.get("with", {})
                require(not declares_reader or any(TOKEN in value for _, value in secret_values(step)), "unreviewed reader binding")
        findings = []
        if "pull_request_target" in events:
            findings.append("pull_request_target is prohibited")
        if not readers:
            return findings + (["fork workflow references repository secrets"] if fork_workflow and references else [])
        if repository == "ElevenID/application":
            require(repository_id == APPLICATION_RENAME_ID,
                    "future application reader requires the existing repository identity")
            repository = "ElevenID/marty-ui"
        require(repository in REPOSITORIES, "source reader is not approved for this repository")
        require(events <= EVENTS, "source reader has an unsupported workflow event")
        helper_alternates = (
            (APPLICATION_RENAME_HELPER_SHA256,) if repository in {"ElevenID/marty-core", "ElevenID/marty-ui"} else ()
        )
        if repository in {"ElevenID/marty-core", "ElevenID/marty-ui", "ElevenID/marty-verifier", "ElevenID/marty-credentials"}:
            helper_alternates += (CORE_HOST_FETCH_HELPER_SHA256,)
        helper_digest = reviewed_file(root, HELPER, ADDITIONAL_HELPER_SHA256.get(repository, HELPER_SHA256),
                                      approved_alternates=helper_alternates)
        consumed = set()
        for job_name, job in jobs.items():
            steps = job.get("steps", [])
            for scope in (document, job):
                env = scope.get("env", {})
                require(not (PROTECTED_ENV & set(env)), "workflow/job overrides trusted runner context")
            if job.get("uses") and any(TOKEN in value for _, value in secret_values(job)):
                require(repository == "ElevenID/marty-authenticator" and workflow_path == NATIVE_FLUTTER_CALLER,
                        "native Flutter reader delegation is restricted to the canonical Auth quality workflow")
                require(job_name == "flutter-quality" and job == {
                    "uses": NATIVE_FLUTTER_CALLEE,
                    "with": NATIVE_FLUTTER_INPUTS,
                    "secrets": {TOKEN: DIRECT},
                }, "unreviewed native Flutter reader delegation, inputs or callee")
                consumed.add(("jobs", job_name, "secrets", TOKEN))
            for index, step in enumerate(steps):
                refs = secret_values(step)
                if not any(TOKEN in value for _, value in refs):
                    continue
                normal_step(step)
                validate_reader_expressions(step)
                require(len(refs) == 1, "reader step must not receive other repository secrets")
                require(refs[0][0] in {("env", TOKEN), ("with", "private-forks-read-token")}, "reader must use its dedicated step input")
                if step.get("uses"):
                    path, activation = docker_fetch(root, step, job, repository, workflow_path=workflow_path)
                else:
                    defaults = {**document.get("defaults", {}).get("run", {}), **job.get("defaults", {}).get("run", {})}
                    require(step.get("working-directory", defaults.get("working-directory", "${{ github.workspace }}")) == "${{ github.workspace }}", "fetch inherits an unreviewed working directory")
                    path, activation = host_fetch(
                        step, repository, workflow_path=workflow_path,
                        job_name=job_name, job=job, helper_digest=helper_digest, root=root, step_index=index,
                    )
                checked = False
                for previous in steps[:index]:
                    if "private-forks.py" not in str(previous.get("run", "")) or " check" not in str(previous.get("run", "")):
                        continue
                    checker = check_program(previous, repository)
                    condition = previous["if"]
                    if checker == path and (activation == condition or activation.startswith(condition + " &&")):
                        checked = True
                require(checked, "reader lacks a prior credential-free trust check that always covers its activation")
                consumed.add(("jobs", job_name, "steps", index) + refs[0][0])
        for path, value in references:
            if path not in consumed and (fork_workflow or TOKEN in value):
                findings.append("repository secret is outside the reviewed source-fetch step")
        return findings
    except yaml.YAMLError:
        # PyYAML diagnostics can include the offending source line. Do not
        # return that source text to callers or their logs.
        return ["workflow YAML could not be parsed"]
    except (ValueError, TypeError, AttributeError, OSError) as error:
        return [str(error)]
