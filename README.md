# arma

A harness, written in Rust, for coordinating coding work between AI models. It runs on your own computer. **It is not finished:** you cannot give it a coding task from the command line yet.

![Output of arma route dry-run on an example scenario: with budget left it picks a free model that is good enough; with almost no budget it picks none and says why](docs/img/route-dry-run.png)

*A real run on the example scenario in this repository. The models and prices in it are made up.*

## Run it

You need [rustup](https://rust-lang.org/tools/install/), Git and a C compiler, on macOS or Linux.

```bash
git clone https://github.com/DivineDemon/arma && cd arma
cargo run -p arma-cli -- route dry-run tests/fixtures/route_sim/scenario.json
cargo run -p arma-cli -- catalog tests/fixtures/catalog-export/snapshot.json
```

Both commands were run on Linux with Rust 1.89. Neither calls a model or needs a key.

## What works

| Command | What it does |
| --- | --- |
| `route dry-run` | Shows which model the routing rules would pick in a scenario, and why the others lost. |
| `catalog` | Shows a saved list of models with their prices and how old each fact is. An unknown price stays unknown, not zero. |
| `backup`, `verify`, `restore`, `migrate --dry-run` | Looks after the state on disk. |
| `audit` | Reads back a recorded handoff, event or piece of evidence. |
| `project export` | Writes what arma remembers about a project into `ARMA_PROJECT.md`, `AGENTS.md` and a skill file. Files you changed are kept. |
| `team inspect`, `context inspect` | Shows a saved team step or context report. |

Run `cargo run -p arma-cli -- --help` for the arguments.

## What does not work yet

- No command starts an agent on a task. The engine is a library with tests.
- The connections to Codex, OpenCode, Antigravity and OpenRouter are behind [feature flags](crates/cli/Cargo.toml), off by default. They were not tried against the real services for this page.
- On Linux the file tools need the `openat2` system call (kernel 5.6 or newer). Some sandboxes, such as gVisor, do not have it, and many tests fail there.

## Inside

Seven crates in [`crates/`](crates/): domain, store, runtime, providers, intelligence, engine and cli. Plans are in the [implementation plan](IMPLEMENTATION_PLAN.md) and [`roadmap/`](roadmap/), the limits of trust in the [threat model](docs/threat-model.md).

## Check it

`just check` runs what CI runs (Python 3.11+ and cargo-deny are needed too).

## Licence

[GPL-3.0](LICENSE)
