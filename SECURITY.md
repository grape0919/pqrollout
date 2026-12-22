# Security

pqrollout reads source files and lockfiles and, for `probe`, fetches the public metadata of an
issuer you name. It does not execute the code of the project it reads and implements no
cryptography.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private vulnerability
reporting on this repository (Security tab, "Report a vulnerability").

Things worth reporting:

- input (source files, lockfiles, issuer responses) that makes the tool run code, write outside
  the paths it was given, or hang,
- a result that says a project is ready, or a gate that passes, when the tool had the information to
  know it is not.

Any other wrong result (a blocker that is not one, a site it missed and warned about, a wrong library
version) is an ordinary bug: open an issue, as `CONTRIBUTING.md` describes.

## What a passing result means

A passing gate says that the code the tool could read meets the conditions of the stage. It is not
a statement that a system is secure or "quantum safe". The README lists what is not read. Sites of
the project's own whose algorithms could not be read fail the gate unless `--allow-unjudged` is
given; code the tool does not recognise at all cannot fail it.
