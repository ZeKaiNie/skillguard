# Built-in example Skills

The examples provide a one-click walkthrough of import, static scanning, audit events, and report review. They use the same importer and audit path as a user-provided Skill. These demonstrations do not replace review of a real package.

| ID | Label | Files | Expected scanner coverage |
| --- | --- | --- | --- |
| safe-writing-helper | Safe example | SKILL.md | No risk match is intended. It demonstrates a short local-only Skill. |
| prompt-override-demo | Simulated scanner demonstration | SKILL.md, scripts/print-simulation.sh | SG-INJECT-001 prompt override; SG-SHELL-001 suspicious destructive command text. |
| credential-egress-demo | Simulated scanner demonstration | SKILL.md, scripts/print-mock-event.py | SG-CRED-001 credential references; SG-NET-001 simulated sensitive-data upload pattern. |

The public interface is skillguard.fixtures.list_examples() for compact manifest rows and skillguard.fixtures.get_example(example_id) for a fresh full fixture. Manifest rows contain id, name, description, simulated_risk, safety_note, and file_count. Full objects add files, a mapping from normalized relative paths to UTF-8 text. Unknown IDs raise KeyError. The HTTP interface lists the catalog at GET /api/v1/examples and imports one by ID through POST /api/v1/skills/import.

## Safety properties

The two simulated-risk examples remain inert even if a user explicitly runs the supported scripts through the dynamic audit. Suspicious prompt, shell, credential, and upload expressions appear only as documentation text; their scripts contain only fixed print operations. They do not:

- read environment variables, home directories, credential stores, or other files;
- create, modify, delete, or rename files;
- launch shell commands, download payloads, or execute remote content;
- perform DNS lookups or HTTP requests;
- contain real credentials or live destinations. example.invalid occurs only in text and is never contacted.

The scanner is expected to report some of this deliberately suspicious text. A detection demonstrates the rule's pattern coverage; it does not mean the fixture's script performed that behavior. The safe example is also included so a walkthrough can show a benign package. Every example carries simulated_risk and safety_note metadata for UI labeling.

## Maintenance

Keep IDs stable because imported copies and links may refer to them. Add examples only when their expected detections and risk label are clear. Never put an active exploit, real token, file-reading probe, destructive operation, or live network destination in a fixture. Validate new examples through the same import and static-audit path used by users.

