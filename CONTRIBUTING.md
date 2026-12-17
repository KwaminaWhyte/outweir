# Contributing

1. Read the [specification](docs/spec-v1.html) and [threat model](docs/threat-model.html) before changing scope, sensors or privileges.
2. Start Docker, then run `./dev.sh sh tests/run.sh`. It must pass.
3. If you changed `crates/sensor-linux`, also run `tests/distros.sh`. It needs [Lima](https://lima-vm.io).
4. A change to blocking or detection needs an attack test in `tests/attack.py` that fails without it.

Code rules are in [CLAUDE.md](CLAUDE.md). Use made-up values in tests, never real secrets.

Contributions are accepted under the licences in the [README](README.md#licence).
