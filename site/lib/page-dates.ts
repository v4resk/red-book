import { execFileSync } from 'node:child_process';

/**
 * Build-time page dates for the RSS feed and sitemap.
 *
 * MDX frontmatter has no date field, so git is the source of truth. One
 * `git log` pass builds a file -> most-recent-author-date map.
 *
 * Noise commits are skipped: the bot's link-metadata refresh rewrites 10-25
 * content files, and the one-off GitBook migration touched the whole book.
 * Without those exclusions every metadata refresh (or the migration) would
 * look like a mass content update.
 *
 * Fumadocs' `page.path` is relative to `content/docs`, so the map is keyed the
 * same way. The repository-root paths emitted by git are normalised below.
 */
const CONTENT_PREFIXES = ['site/content/docs/', 'content/docs/'];

function normalizePath(raw: string): string | undefined {
  for (const prefix of CONTENT_PREFIXES) {
    if (raw.startsWith(prefix)) return raw.slice(prefix.length);
  }
  return undefined;
}

function isNoiseCommit(subject: string): boolean {
  return (
    subject.startsWith('chore(site): refresh resource-link metadata') ||
    subject.startsWith('Migrate The Red-Book from GitBook') ||
    subject.includes('[skip ci]')
  );
}

function git(args: string[]): string {
  return execFileSync('git', args, {
    cwd: process.cwd(),
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
}

let cache: Map<string, Date> | undefined;

export function getPageDates(): Map<string, Date> {
  if (cache) return cache;

  const dates = new Map<string, Date>();

  try {
    const log = git([
      '-c',
      'core.quotepath=off',
      'log',
      '--format=commit:%aI%x1f%s',
      '--name-only',
      '--no-merges',
      '--',
      'content/docs',
    ]);

    let date: Date | undefined;
    let skip = false;

    for (const line of log.split('\n')) {
      if (line.startsWith('commit:')) {
        const [iso, ...subject] = line.slice('commit:'.length).split('\x1f');
        const parsed = new Date(iso);
        date = Number.isNaN(parsed.getTime()) ? undefined : parsed;
        skip = isNoiseCommit(subject.join('\x1f'));
        continue;
      }

      if (!line || skip || !date) continue;

      const path = normalizePath(line);
      if (path?.endsWith('.mdx') && !dates.has(path)) {
        dates.set(path, date);
      }
    }
  } catch (error) {
    console.warn(
      '[page-dates] git history unavailable; feed dates fall back to build time',
      error,
    );
  }

  // Local preview only: uncommitted edits have no commit date, so include them
  // so a build before the commit still shows the new pages in the feed. In CI
  // the tree can be dirty because the link-metadata step has just rewritten
  // cards; that must not masquerade as a content update.
  if (process.env.CI !== 'true') {
    const now = new Date();

    for (const args of [
      ['diff', 'HEAD', '--name-only', '--', 'content/docs'],
      ['ls-files', '--others', '--exclude-standard', '--', 'content/docs'],
    ]) {
      try {
        for (const line of git(args).split('\n')) {
          const path = normalizePath(line.trim());
          if (path?.endsWith('.mdx')) dates.set(path, now);
        }
      } catch {
        // A damaged worktree should not fail the build.
      }
    }
  }

  cache = dates;
  return dates;
}

export function getPageDate(pagePath: string): Date | undefined {
  return getPageDates().get(pagePath);
}
