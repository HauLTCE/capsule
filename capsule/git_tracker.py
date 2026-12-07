"""Git state capturer and sandbox working-tree replayer for Capsule."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional, Set, Union

from .models import GitSnapshot
from .redactor import SecretScrubber


def _safe_dest_path(target_root: Path, rel_path: str) -> Optional[Path]:
    """Validates that `rel_path` resolves strictly inside `target_root` without symlink or drive escapes."""
    if not rel_path or "\x00" in rel_path:
        return None
    safe_rel = Path(rel_path)
    if safe_rel.is_absolute() or safe_rel.drive or ".." in safe_rel.parts:
        return None
    root_resolved = target_root.resolve()
    dest = (root_resolved / safe_rel).resolve()
    try:
        dest.relative_to(root_resolved)
    except ValueError:
        return None
    # Ensure no existing parent component inside target_root is a symlink
    curr = root_resolved
    for part in safe_rel.parts[:-1]:
        curr = curr / part
        if curr.is_symlink():
            return None
    if dest.is_symlink():
        return None
    return dest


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
        git_timeout: float = 15.0,
    ) -> None:
        self.scrubber = scrubber
        self.max_untracked_file_bytes = max_untracked_file_bytes
        self.max_untracked_files = max_untracked_files
        self.git_timeout = git_timeout

    def _run_git(self, args: List[str], cwd: Path) -> Optional[str]:
        try:
            proc = subprocess.run(
                ["git", *args],
                cwd=str(cwd),
                capture_output=True,
                text=True,
                timeout=self.git_timeout,
                check=False,
            )
            if proc.returncode == 0:
                return proc.stdout
            return None
        except (subprocess.SubprocessError, OSError):
            return None

    def capture(self, repo_dir: Union[str, Path]) -> GitSnapshot:
        """Captures Git commit, branch, scrubbed diffs, and untracked source files."""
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

        if self.scrubber:
            if staged_diff:
                staged_diff = self.scrubber.scrub_string(staged_diff, key_hint="git.staged_diff")
            if unstaged_diff:
                unstaged_diff = self.scrubber.scrub_string(unstaged_diff, key_hint="git.unstaged_diff")

        # Determine true dirty status before capping/filtering untracked files
        porcelain = self._run_git(["status", "--porcelain"], root_path) or ""
        is_dirty = bool(porcelain.strip())

        # Collect untracked files using -z to handle spaces and non-ASCII filenames safely
        untracked_out = (
            self._run_git(["ls-files", "-z", "--others", "--exclude-standard"], root_path) or ""
        )
        untracked_files: Dict[str, str] = {}
        count = 0
        for rel_path in untracked_out.split("\x00"):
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
            if not full_path.is_file() or full_path.is_symlink():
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

        # Recent commits using unit separator (\x1f) so '|' in author names doesn't break parsing
        log_out = (
            self._run_git(
                ["log", "-n", "5", "--pretty=format:%H%x1f%an%x1f%ad%x1f%s", "--date=iso"],
                root_path,
            )
            or ""
        )
        recent_commits: List[Dict[str, str]] = []
        for line in log_out.splitlines():
            parts_log = line.split("\x1f", 3)
            if len(parts_log) == 4:
                author = parts_log[1]
                subject = parts_log[3]
                if self.scrubber:
                    author = self.scrubber.scrub_string(author, key_hint="git.commit_author")
                    subject = self.scrubber.scrub_string(subject, key_hint="git.commit_subject")
                recent_commits.append(
                    {
                        "sha": parts_log[0],
                        "author": author,
                        "date": parts_log[2],
                        "subject": subject,
                    }
                )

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
        exclude_paths: Optional[Set[str]] = None,
    ) -> Dict[str, str]:
        """Captures lightweight source files (.py, .js, .ts, .json, .sql, etc.) for standalone sandbox replay."""
        root = Path(project_dir).resolve()
        if not root.exists():
            return {}
        allowed_exts = {
            ".py", ".js", ".ts", ".json", ".sql", ".sh", ".toml", ".yaml", ".yml", ".ini", ".cfg",
        }
        excluded = exclude_paths or set()
        snapshot: Dict[str, str] = {}
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(
                d for d in dirnames if d not in cls.IGNORED_DIRS and not d.startswith(".")
            )
            for fname in sorted(filenames):
                if fname.startswith(".env"):
                    continue
                fpath = Path(dirpath) / fname
                if fpath.is_symlink() or fpath.suffix.lower() not in allowed_exts:
                    continue
                try:
                    if fpath.stat().st_size > max_file_bytes:
                        continue
                    rel = fpath.relative_to(root).as_posix()
                    if rel in excluded:
                        continue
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
    def _patch_contains_symlink(patch_text: str) -> bool:
        return "new file mode 120000" in patch_text or "old mode 120000" in patch_text

    @staticmethod
    def _apply_patch(target: Path, patch_text: str, patch_name: str) -> bool:
        if not patch_text.strip() or GitReplayer._patch_contains_symlink(patch_text):
            return False
        patch_file = target / patch_name
        try:
            patch_file.write_text(patch_text, encoding="utf-8")
            res = subprocess.run(
                ["git", "apply", "--whitespace=nowarn", str(patch_file)],
                cwd=str(target),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            return res.returncode == 0
        except (subprocess.SubprocessError, OSError):
            return False
        finally:
            patch_file.unlink(missing_ok=True)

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
            src_candidate = Path(source_repo_dir).resolve()
            top = None
            try:
                proc = subprocess.run(
                    ["git", "rev-parse", "--show-toplevel"],
                    cwd=str(src_candidate),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    top = Path(proc.stdout.strip())
            except (subprocess.SubprocessError, OSError):
                top = None

            if top is not None:
                try:
                    subprocess.run(
                        ["git", "clone", "--quiet", "--no-hardlinks", str(top), str(target / "repo")],
                        capture_output=True,
                        text=True,
                        timeout=30,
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
                            timeout=10,
                            check=False,
                        )
                except (subprocess.SubprocessError, OSError):
                    cloned_repo = False

        # 2. If we cloned a git repo, apply staged & unstaged diffs BEFORE falling back to app_snapshot
        if cloned_repo:
            applied_staged = GitReplayer._apply_patch(
                target, git_snap.staged_diff, ".capsule_staged.patch"
            )
            applied_unstaged = GitReplayer._apply_patch(
                target, git_snap.unstaged_diff, ".capsule_unstaged.patch"
            )

        # 3. Write bundled app_snapshot files (always when not cloned, or if patches didn't apply cleanly)
        written_files: List[str] = []
        should_write_snapshot = (not cloned_repo) or (
            bool(git_snap.staged_diff.strip()) and not applied_staged
        ) or (
            bool(git_snap.unstaged_diff.strip()) and not applied_unstaged
        )
        if should_write_snapshot:
            for rel_path, content in (app_snapshot or {}).items():
                dest = _safe_dest_path(target, rel_path)
                if dest is None:
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")
                written_files.append(rel_path)

        # 4. Write untracked files
        untracked_written: List[str] = []
        for rel_path, content in (git_snap.untracked_files or {}).items():
            dest = _safe_dest_path(target, rel_path)
            if dest is None:
                continue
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
