"""Git state capturer and sandbox working-tree replayer for Capsule."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Set, Union

from .models import GitSnapshot
from .redactor import SecretScrubber


class GitCapturer:
    """Captures exact local Git repository state (HEAD, branch, staged/unstaged diffs, untracked files)."""

    IGNORED_DIRS: Set[str] = {
        ".git",
        ".capsule_state",
        "__pycache__",
        ".pytest_cache",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
    }

    IGNORED_EXTENSIONS: Set[str] = {
        ".capsule",
        ".pyc",
        ".pyo",
        ".so",
        ".dylib",
        ".dll",
        ".db",
        ".sqlite",
        ".sqlite3",
        ".db-shm",
        ".db-wal",
        ".log",
    }

    def __init__(
        self,
        scrubber: Optional[SecretScrubber] = None,
        max_untracked_file_bytes: int = 65536,
        max_untracked_files: int = 50,
    ) -> None:
        self.scrubber = scrubber
        self.max_untracked_file_bytes = max_untracked_file_bytes
        self.max_untracked_files = max_untracked_files

    @staticmethod
    def _run_git(args: List[str], cwd: Path) -> Optional[str]:
        try:
            proc = subprocess.run(
                ["git", *args],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                return proc.stdout
            return None
        except Exception:
            return None

    def capture(self, repo_dir: Union[str, Path]) -> GitSnapshot:
        """Captures Git commit, branch, diffs, and untracked source files."""
        target = Path(repo_dir).resolve()
        if not target.exists():
            return GitSnapshot(is_git_repo=False)

        top_level = self._run_git(["rev-parse", "--show-toplevel"], target)
        if not top_level:
            return GitSnapshot(is_git_repo=False)

        root_path = Path(top_level.strip())
        commit_sha = (self._run_git(["rev-parse", "HEAD"], root_path) or "").strip()
        branch = (
            self._run_git(["rev-parse", "--abbrev-ref", "HEAD"], root_path) or ""
        ).strip()
        staged_diff = self._run_git(["diff", "--cached", "--no-color"], root_path) or ""
        unstaged_diff = self._run_git(["diff", "--no-color"], root_path) or ""

        # Collect untracked files
        untracked_out = (
            self._run_git(["ls-files", "--others", "--exclude-standard"], root_path) or ""
        )
        untracked_files: Dict[str, str] = {}
        count = 0
        for rel_line in untracked_out.splitlines():
            rel_path = rel_line.strip()
            if not rel_path:
                continue
            parts = Path(rel_path).parts
            if any(p in self.IGNORED_DIRS for p in parts):
                continue
            if Path(rel_path).suffix.lower() in self.IGNORED_EXTENSIONS:
                continue
            # Never bundle raw .env files in untracked git files (environment snapshot handles them safely)
            if Path(rel_path).name.startswith(".env"):
                continue

            full_path = root_path / rel_path
            if not full_path.is_file():
                continue
            try:
                if full_path.stat().st_size > self.max_untracked_file_bytes:
                    continue
                content = full_path.read_text(encoding="utf-8")
                if self.scrubber:
                    content = self.scrubber.scrub_string(content, key_hint=f"git.{rel_path}")
                untracked_files[rel_path] = content
                count += 1
                if count >= self.max_untracked_files:
                    break
            except (UnicodeDecodeError, OSError):
                continue

        # Recent commits
        log_out = (
            self._run_git(
                ["log", "-n", "5", "--pretty=format:%H|%an|%ad|%s", "--date=iso"],
                root_path,
            )
            or ""
        )
        recent_commits: List[Dict[str, str]] = []
        for line in log_out.splitlines():
            parts_log = line.split("|", 3)
            if len(parts_log) == 4:
                recent_commits.append(
                    {
                        "sha": parts_log[0],
                        "author": parts_log[1],
                        "date": parts_log[2],
                        "subject": parts_log[3],
                    }
                )

        is_dirty = bool(staged_diff.strip() or unstaged_diff.strip() or untracked_files)
        return GitSnapshot(
            is_git_repo=True,
            commit_sha=commit_sha,
            branch=branch,
            is_dirty=is_dirty,
            staged_diff=staged_diff,
            unstaged_diff=unstaged_diff,
            untracked_files=untracked_files,
            recent_commits=recent_commits,
            repo_root=root_path.name,
        )

    @classmethod
    def capture_app_source_snapshot(
        cls,
        project_dir: Union[str, Path],
        scrubber: Optional[SecretScrubber] = None,
        max_files: int = 40,
        max_file_bytes: int = 65536,
    ) -> Dict[str, str]:
        """Captures lightweight source files (.py, .js, .ts, .json, .sql) for standalone sandbox replay."""
        root = Path(project_dir).resolve()
        if not root.exists():
            return {}
        allowed_exts = {".py", ".js", ".ts", ".sql", ".sh", ".toml", ".yaml", ".yml", ".ini", ".cfg"}
        snapshot: Dict[str, str] = {}
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in cls.IGNORED_DIRS and not d.startswith(".")]
            for fname in sorted(filenames):
                if fname.startswith(".env"):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() not in allowed_exts:
                    continue
                try:
                    if fpath.stat().st_size > max_file_bytes:
                        continue
                    rel = str(fpath.relative_to(root))
                    text = fpath.read_text(encoding="utf-8")
                    if scrubber:
                        text = scrubber.scrub_string(text, key_hint=f"src.{rel}")
                    snapshot[rel] = text
                    count += 1
                    if count >= max_files:
                        return snapshot
                except (UnicodeDecodeError, OSError):
                    continue
        return snapshot


class GitReplayer:
    """Reconstructs captured Git state and source files inside a target or sandbox directory."""

    @staticmethod
    def materialize_workspace(
        git_snap: GitSnapshot,
        app_snapshot: Dict[str, str],
        sandbox_dir: Union[str, Path],
        source_repo_dir: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        """Reconstructs the exact source tree (base repo + staged/unstaged diffs + untracked files)."""
        target = Path(sandbox_dir).resolve()
        target.mkdir(parents=True, exist_ok=True)
        applied_staged = False
        applied_unstaged = False
        cloned_repo = False

        # 1. If a local git repo is available and git_snap is a git repo, clone/checkout base commit
        if source_repo_dir and git_snap.is_git_repo:
            src_repo = Path(source_repo_dir).resolve()
            if (src_repo / ".git").exists():
                try:
                    subprocess.run(
                        ["git", "clone", "--quiet", "--no-hardlinks", str(src_repo), str(target / "repo")],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=True,
                    )
                    target = target / "repo"
                    cloned_repo = True
                    if git_snap.commit_sha:
                        subprocess.run(
                            ["git", "checkout", "--quiet", "-f", git_snap.commit_sha],
                            cwd=str(target),
                            capture_output=True,
                            text=True,
                            timeout=5,
                            check=False,
                        )
                except Exception:
                    cloned_repo = False

        # 2. Write bundled app_snapshot files (ensuring standalone replay works even without git repo)
        written_files: List[str] = []
        for rel_path, content in (app_snapshot or {}).items():
            safe_rel = Path(rel_path)
            if safe_rel.is_absolute() or ".." in safe_rel.parts:
                continue
            dest = target / safe_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            written_files.append(rel_path)

        # 3. If we cloned a git repo and have diffs, apply staged & unstaged diffs
        if cloned_repo:
            if git_snap.staged_diff.strip():
                patch_file = target / ".capsule_staged.patch"
                patch_file.write_text(git_snap.staged_diff, encoding="utf-8")
                res = subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", str(patch_file)],
                    cwd=str(target),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                applied_staged = res.returncode == 0
                patch_file.unlink(missing_ok=True)

            if git_snap.unstaged_diff.strip():
                patch_file = target / ".capsule_unstaged.patch"
                patch_file.write_text(git_snap.unstaged_diff, encoding="utf-8")
                res = subprocess.run(
                    ["git", "apply", "--whitespace=nowarn", str(patch_file)],
                    cwd=str(target),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                applied_unstaged = res.returncode == 0
                patch_file.unlink(missing_ok=True)
                # Ensure app_snapshot reflects the final modified files if patch already in app_snapshot
                for rel_path, content in (app_snapshot or {}).items():
                    safe_rel = Path(rel_path)
                    if not safe_rel.is_absolute() and ".." not in safe_rel.parts:
                        dest = target / safe_rel
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        dest.write_text(content, encoding="utf-8")

        # 4. Write untracked files
        untracked_written: List[str] = []
        for rel_path, content in (git_snap.untracked_files or {}).items():
            safe_rel = Path(rel_path)
            if safe_rel.is_absolute() or ".." in safe_rel.parts:
                continue
            dest = target / safe_rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            untracked_written.append(rel_path)

        return {
            "workspace_dir": str(target),
            "cloned_git_repo": cloned_repo,
            "commit_sha": git_snap.commit_sha,
            "branch": git_snap.branch,
            "applied_staged_diff": applied_staged,
            "applied_unstaged_diff": applied_unstaged,
            "files_materialized": len(set(written_files + untracked_written)),
            "untracked_files_restored": len(untracked_written),
        }
