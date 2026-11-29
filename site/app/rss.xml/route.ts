import { getPageDates } from '@/lib/page-dates';
import { source } from '@/lib/source';
import { absolute, siteDescription, siteName, siteUrl } from '@/lib/seo';

export const dynamic = 'force-static';

const MAX_ITEMS = 40;

type Page = (typeof source)['$inferPage'];

const SECTION_LABELS: Record<string, string> = {
  redteam: 'Red-Teaming',
  'web-pentesting': 'Web Pentesting',
  'network-pentesting': 'Network & Wireless',
  ad: 'Active Directory',
  'smart-contracts-pentesting': 'Smart Contracts',
  'cloud-cicd-pentesting': 'Cloud & CI/CD',
  'ai-red-teaming': 'AI Red-Teaming',
};

function escapeXml(value: string): string {
  return value.replace(/[<>&'"]/g, (char) => {
    switch (char) {
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '&':
        return '&amp;';
      case "'":
        return '&apos;';
      default:
        return '&quot;';
    }
  });
}

function sectionLabel(page: Page): string {
  const root = page.slugs[0];
  if (!root) return 'The Red-Book';
  return SECTION_LABELS[root] ?? root;
}

export function GET() {
  const dates = getPageDates();
  // Degraded mode: no git history at all (for example a source tarball).
  // Publish the current pages rather than an empty feed.
  const fallback = dates.size === 0 ? new Date() : undefined;

  const items = source
    .getPages()
    .filter((page) => !page.data.wip)
    .map((page) => ({ page, date: dates.get(page.path) ?? fallback }))
    .filter(
      (item): item is { page: Page; date: Date } => item.date !== undefined,
    )
    .sort(
      (a, b) =>
        b.date.getTime() - a.date.getTime() ||
        a.page.data.title.localeCompare(b.page.data.title),
    )
    .slice(0, MAX_ITEMS);

  const feedUrl = absolute('/rss.xml');
  const lastBuildDate = (items[0]?.date ?? new Date()).toUTCString();

  const itemsXml = items
    .map(({ page, date }) => {
      const url = absolute(page.url);
      const category = sectionLabel(page);
      const description =
        page.data.description?.trim() ||
        `${page.data.title} - ${category} page in The Red-Book.`;

      return [
        '    <item>',
        `      <title>${escapeXml(page.data.title)}</title>`,
        `      <link>${escapeXml(url)}</link>`,
        `      <guid isPermaLink="true">${escapeXml(url)}</guid>`,
        `      <pubDate>${date.toUTCString()}</pubDate>`,
        `      <description>${escapeXml(description)}</description>`,
        `      <category>${escapeXml(category)}</category>`,
        '    </item>',
      ].join('\n');
    })
    .join('\n');

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">
  <channel>
    <title>${escapeXml(siteName)}</title>
    <link>${escapeXml(`${siteUrl}/`)}</link>
    <description>${escapeXml(siteDescription)}</description>
    <language>en</language>
    <lastBuildDate>${lastBuildDate}</lastBuildDate>
    <atom:link href="${escapeXml(feedUrl)}" rel="self" type="application/rss+xml" />
${itemsXml}
  </channel>
</rss>
`;

  return new Response(xml, {
    headers: {
      'Content-Type': 'application/rss+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600',
    },
  });
}
