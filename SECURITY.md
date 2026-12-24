# Security Policy

## Reporting a Vulnerability

Do not open a public GitHub issue for security bugs.

Email or message the repository maintainer privately with:

- The affected file or command
- Steps to reproduce
- Any sample output with secrets masked

You will get an acknowledgment once the report is reviewed. Fixes are shipped on `main` as soon as they pass CI.

## Scope

WolfGate is a defensive, non-destructive scanner. Issues involving leaked secrets in output, bypassed redaction, unsafe execution of scanned repo code, or unintended network calls in offline mode are treated as high priority.
