# Optional Plugin Interface (`plugins.example/`)

BastionLab separates its public core security runtime from operator-specific plugins.

- `example-plugin/` — neutral reference template (`SKILL.md` + zero-token CLI entrypoint) showing how to package custom opt-in extensions without touching `core_extensions/` or security boundaries.
- Use `scripts/export_private_ops.sh` to install local plugins into a private workspace (`chmod 0700`) without committing operator-specific workflows into the public repository.
