"""Conservative offline artifact boundaries; no Git executable is required."""
from pathlib import Path
import os
import stat
import json
import unicodedata

ROOT = Path(__file__).resolve().parents[2]


def worktree_roots():
    roots = [ROOT]
    fallback=ROOT/'docs/c0-final/PROTECTED_PATHS.json'
    if fallback.is_file():
        data=json.loads(fallback.read_text(encoding='utf-8'))
        for name in data['registered_project_roots_at_preparation']+data['additional_protected_roots']:
            candidate=Path(name)
            if not candidate.is_absolute() or candidate.drive.startswith("\\\\"):
                raise ValueError('Unsafe protected-root declaration')
            roots.append(candidate.resolve())
    marker = ROOT / ".git"
    if not marker.exists():
        return roots  # External test archives are bounded by their outer archive runner.
    if marker.is_file():
        text = marker.read_text(encoding="utf-8").strip()
        if not text.startswith("gitdir: "):
            raise ValueError("Invalid repository metadata")
        gitdir = (ROOT / text[8:]).resolve()
    else:
        gitdir = marker.resolve()
    common = gitdir / "commondir"
    common = (gitdir / common.read_text().strip()).resolve() if common.is_file() else gitdir
    roots.append(common.parent)
    registry = common / "worktrees"
    if registry.is_dir():
        for entry in registry.iterdir():
            pointer = entry / "gitdir"
            if pointer.is_file():
                roots.append(Path(pointer.read_text().strip()).parent.resolve())
    return roots


def external_path(value, *, must_exist=False):
    path = Path(value)
    if not path.is_absolute() or path.drive.startswith("\\\\") or any(part == ".." for part in path.parts):
        raise ValueError("Absolute local paths without traversal are required")
    for part in path.parts[1:]:
        folded = unicodedata.normalize("NFKC", part).casefold()
        if ":" in part or part != part.rstrip(" .") or any(word in folded for word in ("cybersecurity_ai", "backup", "evidence")):
            raise ValueError("Reserved or ambiguous artifact destination")
    for parent in (path, *path.parents):
        if parent.is_symlink() or getattr(os.path, "isjunction", lambda p: False)(parent) or (parent.exists() and getattr(parent.lstat(), "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)):
            raise ValueError("Symlink/junction artifact paths are not allowed")
    path = path.resolve(strict=must_exist)
    if any(path.is_relative_to(root) for root in worktree_roots()):
        raise ValueError("Artifacts and authority state must remain outside project worktrees")
    if path.is_file() and path.stat().st_nlink != 1:
        raise ValueError("Hard-linked authority/artifact files are not allowed")
    return path
