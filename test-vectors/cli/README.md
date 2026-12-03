# CLI output vectors

`t07-forged-valid-line.json` is the red-team proof of concept of 5 December 2026: the
public sample receipt (`app.aqta.ai/samples/sample-receipt.json`, pinned key
`9Y3Eiq6V8QjRDUM5nPqSwKIOPQaoEU4SbagfYFdvWa4`) with one extra member whose name is a
carriage return, an erase-line sequence and a green "valid" line. Under the strict
default it is refused as an unknown field (exit 1). Before 1.4.4 both CLIs printed the
name raw, so a terminal showed only the forged green line. Both CLI test suites
(`cli-safety.test.ts`, `test_cli_safety.py`) require that no output mode prints a
control, C1 or bidirectional formatting character for it.
