# Analyst installation

Use Python 3.12+, Node.js 22+, a supported local host, and an unlocked OS credential store. The packages include built JavaScript and artwork.

```sh
uv tool install ./vigilance_client-0.1.0-py3-none-any.whl
vigilance join https://core.example.test --name 'Analyst'
```

Enter your invitation at the masked terminal prompt. Ensure the host sees the `vigilance` executable on PATH. An organizational private CA can be loaded via `VIGILANCE_CORE_CA` pointing to its public certificate. Use `vigilance status` to check the connection. Use `vigilance logout` to revoke the profile. Set distinct `VIGILANCE_PROFILE` values before launching each host when demonstrating two identities on one computer.

If a session expires, ask an administrator for a recovery invitation from `vigilance recover <member-id>`. Use `vigilance join <Core URL> --name '<name>' --recover` to replace the saved session for the same workspace and keep your membership and case ownership.

## Claude Code

Extract the Claude package. Run `claude --plugin-dir <extracted-directory>` and open `/open-vigilance`. The graphical pane targets local Desktop Code v2.1.337+. Terminal surfaces can show labeled entries. Full Desktop verification is tracked separately from CLI package validation.

## Antigravity

Extract the Antigravity package, then run `agy plugin validate <extracted-directory> --strict` and `agy plugin install <extracted-directory>`. In a new local Antigravity App conversation, open Vigilance in the side pane plugin menu. The documented MCP Apps minimum is v2.34.

## Investigation

Open a case and inspect provenance. Claim it in the terminal using `vigilance claim <case-id>`. Ask the host for a cited draft. Inspect the saved revision via `vigilance case <case-id>`. Analysts use `vigilance submit <case-id> --revision <number>`. An independent reviewer can use `vigilance request-changes` or `vigilance approve` with the same arguments, followed by `vigilance resolve <case-id>` when appropriate. Discuss findings with `vigilance comment <case-id>`.

On upgrade, check the archive checksum, install the new companion wheel, and install the new plugin package. To remove it, use the host's plugin manager, run `vigilance logout`, then `uv tool uninstall vigilance-client`.
