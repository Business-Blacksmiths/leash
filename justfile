# Leash — capability lockfiles for dependencies. `just` lists recipes.
# M0 is a CLI only: no backend services, so there is no `up`/`dev` recipe yet.

default:
    @just --list

# Build the leash binary (release)
build:
    cargo build --release

# Unit tests + offline end-to-end attack fixtures
test:
    cargo test

# Show the PR-style report for each of the five historical attacks
attacks:
    cargo test -q -p leash-cli --test attacks -- --nocapture --test-threads=1

lint:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings

# Run the CLI, e.g. `just leash lock --dir ../my-app`
leash *args:
    cargo run -q --release -p leash-cli -- {{args}}

# Lint the release workflow and Action installer, then test the installer offline (needs actionlint, shellcheck)
release-check: build
    actionlint
    shellcheck action/*.sh
    sh action/install_test.sh target/release/leash

# After a release publishes: pin its checksums for the Action. Check them against the run's job summary, then commit.
pin-release tag:
    gh release download {{tag}} --repo Business-Blacksmiths/leash -p SHA256SUMS -O - >> action/checksums.txt
