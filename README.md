# Static triage

Scores a Windows PE, an ELF, or a script from its bytes. It does not run the file.

A packed-looking section can reach `suspicious`. `high` takes at least 61 points from two different kinds of evidence. URLs in the report are defanged.

Checked on this machine against `C:\Windows\System32` (files were not copied into the repo):

| File | Score | Label |
| --- | ---: | --- |
| notepad.exe | 36 | low |
| cmd.exe | 36 | low |
| where.exe, findstr.exe, attrib.exe, hostname.exe, ping.exe | 8 | informational |

```text
python -m static_triage sample.bin --out report.json
python -m static_triage --batch C:\Windows\System32 --limit 20 --out batch.json
python -m pytest
```

Set `PYTHONPATH=src` if the package is not installed.
