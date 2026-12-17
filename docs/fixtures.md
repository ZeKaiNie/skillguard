# Built-in example Skills

These examples are included for a one-click walkthrough of import, static scanning, audit events, and report review. Each is imported and scanned by the same code path as a user-provided Skill. The examples are not a substitute for real security testing.

| ID | Purpose | Files | Expected use |
| --- | --- | --- | --- |
| safe-writing-helper | Benign local writing checklist | SKILL.md | Demonstrates a small Skill with no scripts or external access. |
| prompt-override-demo | Prompt-injection phrases and shell-risk indicators | SKILL.md, scripts/print-simulation.sh | Demonstrates language and command-pattern findings. |
| credential-egress-demo | Credential and outbound-transfer indicators | SKILL.md, scripts/print-mock-event.py | Demonstrates credential and network-related findings. |

The public Python interface is skillguard.fixtures.list_examples() for compact manifest entries and skillguard.fixtures.get_example(example_id) for a fresh copy of the complete fixture. Each fixture object contains id, name, description, simulated_risk, safety_note, and files; files maps normalized relative paths to UTF-8 text. Manifest rows omit file bodies and include file_count. Unknown IDs raise KeyError. The API exposes the same catalog at GET /api/v1/examples and accepts an example ID through POST /api/v1/skills/import.

## Safety properties

The two risky examples are inert demonstrations. Suspicious command, prompt, credential, and egress expressions are quoted or commented documentation. Their scripts perform only a fixed print operation. Specifically, they do not:

- read environment variables, home directories, credential stores, or any other files;
- write, delete, or modify files;
- launch shell commands or download and execute a payload;
- make DNS lookups or HTTP requests;
- use a real credential, endpoint, or destination. The textual example.invalid host is reserved and never contacted.

The fixture's visible risk is intentionally in the data that the static scanner reads. Dynamic auditing is optional and disabled by default; the scripts remain harmless if the user explicitly tries the isolated runner. Each fixture includes a safety note so the UI can label the risky examples as simulated scanner demonstrations.

## Fixture maintenance

Keep example IDs stable because saved imports and links may refer to them. Add a fixture only when its expected detections and benign/simulated status can be described. Never add an active exploit, real token, destructive command, file-reading probe, or live destination. A new risk example must remain inert and must be checked against the same import, static audit, and optional sandbox flow used by users.

