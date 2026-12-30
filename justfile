dev:
    # concurrently will launch both backend and front end
    cd frontend && npm run dev

run:
    cd frontend && npm run build
    cargo run --bin janux

build:
    cd frontend && npm run build
    cargo build    

release:
    cd frontend && npm run build
    cargo build --release

openapi:
    cargo run -q --bin openapi > frontend/openapi.json
    cd frontend && npm run openapi

# ─── Test commands ─────────────────────────────────────────────
#
# CI-speedup: the in-module suite ran TWICE per CI run — tests/unit_tests.rs
# re-includes every src/ module via #[path], so `--test unit_tests` already
# covers what `--bin janux` runs (tenancy_isolation is included there too
# now). The single unit_tests target runs instead.
#
# Parallelism: the ~60 tests that mutate process-global state hold
# per-family gates (src/test_gate.rs); the rest run concurrent. The explicit
# --test-threads flag overrides the RUST_TEST_THREADS=1 safety default in
# .cargo/config.toml (kept for the integration/e2e targets, whose fixed
# base port + pick_port allocation races under parallel runs). 4 matches the
# ubuntu-latest CI runner; bump locally if you have more cores to burn.
unit:
    @echo "Running unit tests (in-module suite + tests/unit)..."
    JANUX_INTERNAL_TESTS=1 cargo test --test unit_tests --no-fail-fast -- --test-threads=4


integration:
    @echo "Running integration tests..."
    cargo test --test z_integration_tests -- --test-threads=1


e2e:
    @echo "Running HTTP-level e2e tests (real server subprocess)..."
    cargo test --test all_tests -- --test-threads=1


# G-165: browser-driven UI e2e. The SPAs are embedded in `janux` via
# rust-embed, so the frontend must be built first; the harness spawns a
# real `target/debug/janux` subprocess plus a mock Resend, hence the debug
# binary must exist. Browsers are installed by CI; `ui-deps` does it locally.
ui-deps:
    @echo "Installing Playwright + Chromium for the UI e2e suite..."
    cd frontend && npx playwright install --with-deps chromium

ui:
    @echo "Running browser-driven UI e2e tests (real janux subprocess)..."
    cd frontend && npm run build
    cargo build
    cd frontend && npm run e2e


compliant:
    @echo "Running the OIDC/SCIM conformance suite (needs uv)..."
    cd tests/compliant && uv run pytest -q


# UI e2e is opt-out of `test` (it needs a browser); run it via `just ui`.
test: unit integration e2e
