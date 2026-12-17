import io
import os
import tarfile
from pathlib import Path

from blinkvm import Template
from blinkvm._template import _create_ignore_matcher


def test_exact_path_segments_keep_gitignore_and_github():
    ignores = _create_ignore_matcher([".git", "node_modules"])
    assert ignores(".git", True) is True
    assert ignores(".git/HEAD", False) is True
    assert ignores(".git/hooks/pre-commit", False) is True
    assert ignores("packages/app/.git", True) is True
    assert ignores("packages/app/.git/config", False) is True
    assert ignores("node_modules", True) is True
    assert ignores("node_modules/pkg/index.js", False) is True
    assert ignores("apps/web/node_modules/x.js", False) is True

    assert ignores(".gitignore", False) is False
    assert ignores("sub/.gitignore", False) is False
    assert ignores(".github", True) is False
    assert ignores(".github/workflows/ci.yml", False) is False
    assert ignores("my.git", False) is False
    assert ignores("node_modules_cache/a.js", False) is False


def test_globs_negation_anchoring_dir_only_comments_and_escapes():
    ignores = _create_ignore_matcher([
        "# comment line",
        "",
        "   ",
        "*.log",
        "!important.log",
        "dist/",
        "/root-only",
        "src/*.test.ts",
        "**/__snapshots__/",
        "a/**/b",
        "docs/**",
        "build/*",
        "!build/keep.txt",
        "file?.txt",
        "a[0-9].txt",
        "b[!0-9].txt",
        r"\#hash.txt",
        r"\!bang.txt",
        "./anchored-dot",
        "src/**.json",
        "report[]].txt",
    ])

    assert ignores("app.log", False) is True
    assert ignores("logs/app.log", False) is True
    assert ignores("important.log", False) is False
    assert ignores("logs/important.log", False) is False
    assert ignores("app.log.bak", False) is False

    assert ignores("dist", True) is True
    assert ignores("dist/bundle.js", False) is True
    assert ignores("packages/a/dist", True) is True
    assert ignores("dist", False) is False

    assert ignores("root-only", False) is True
    assert ignores("root-only/x", False) is True
    assert ignores("sub/root-only", False) is False

    assert ignores("anchored-dot", False) is True
    assert ignores("sub/anchored-dot", False) is False

    assert ignores("src/foo.test.ts", False) is True
    assert ignores("src/nested/foo.test.ts", False) is False

    assert ignores("__snapshots__", True) is True
    assert ignores("x/y/__snapshots__/a.snap", False) is True

    assert ignores("a/b", False) is True
    assert ignores("a/x/b", False) is True
    assert ignores("a/x/y/b", False) is True
    assert ignores("ab", False) is False

    assert ignores("docs", True) is False
    assert ignores("docs/index.md", False) is True
    assert ignores("docs/a/b.md", False) is True

    assert ignores("build", True) is False
    assert ignores("build/drop.js", False) is True
    assert ignores("build/keep.txt", False) is False

    assert ignores("file1.txt", False) is True
    assert ignores("file12.txt", False) is False
    assert ignores("a5.txt", False) is True
    assert ignores("ax.txt", False) is False
    assert ignores("bx.txt", False) is True
    assert ignores("b5.txt", False) is False
    assert ignores("b/.txt", False) is False

    assert ignores("#comment line", False) is False
    assert ignores("#hash.txt", False) is True
    assert ignores("!bang.txt", False) is True
    assert ignores("", True) is False
    assert ignores(".", True) is False
    assert ignores(r"logs\app.log", False) is True
    assert ignores(r"dist\bundle.js", False) is True
    assert ignores("src/config.json", False) is True
    assert ignores("src/nested/config.json", False) is False
    assert ignores("report].txt", False) is True


def test_template_context_preserves_gitignore_and_applies_globs(tmp_path: Path):
    (tmp_path / ".git" / "hooks").mkdir(parents=True)
    (tmp_path / ".github" / "workflows").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "build").mkdir(parents=True)
    (tmp_path / "src").mkdir(parents=True)

    (tmp_path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\n")
    (tmp_path / ".gitignore").write_text("node_modules/\n")
    (tmp_path / ".github" / "workflows" / "ci.yml").write_text("name: ci\n")
    (tmp_path / "node_modules" / "pkg" / "index.js").write_text("module.exports = 1;\n")
    (tmp_path / "debug.log").write_text("noise\n")
    (tmp_path / "important.log").write_text("keep\n")
    (tmp_path / "build" / "drop.js").write_text("drop\n")
    (tmp_path / "build" / "keep.txt").write_text("keep\n")
    (tmp_path / "src" / "index.ts").write_text("export const x = 1;\n")

    tpl = (
        Template(
            file_context_path=str(tmp_path),
            file_ignore_patterns=[".git", "node_modules", "*.log", "!important.log", "build/*", "!build/keep.txt"],
        )
        .from_image("node:22-slim")
        .copy(".", "/app")
        .copy(".gitignore", "/app/.gitignore-explicit")
        .copy("debug.log", "/app/debug-explicit.log")
    )
    df = tpl._dockerfile()
    raw = tpl._context(df)
    assert raw is not None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
        members = set(tf.getnames())

    assert "ctx/0/.gitignore" in members
    assert "ctx/0/.github/workflows/ci.yml" in members
    assert "ctx/0/important.log" in members
    assert "ctx/0/build/keep.txt" in members
    assert "ctx/0/src/index.ts" in members
    assert "ctx/1/.gitignore" in members
    assert "ctx/2/debug.log" in members

    assert not any("/.git/" in m for m in members)
    assert not any("node_modules" in m for m in members)
    assert "ctx/0/debug.log" not in members
    assert "ctx/0/build/drop.js" not in members
