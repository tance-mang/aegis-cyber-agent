"""Check local Markdown file links."""
from pathlib import Path
import re
root = Path(__file__).resolve().parents[1]
errors = []
for path in [root / "README.md", *root.glob("docs/*.md"), root / "CONTRIBUTING.md", root / "SECURITY.md"]:
    for target in re.findall(r"\]\(([^)]+)\)", path.read_text(encoding="utf-8")):
        if "://" in target or target.startswith("#"):
            continue
        if not (path.parent / target.split("#")[0]).exists():
            errors.append(f"{path.relative_to(root)}: missing {target}")
if errors:
    raise SystemExit("\n".join(errors))
print("Relative documentation file links: OK")
