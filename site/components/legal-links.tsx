// Legal links in the sidebar footer, on every page. Both pages live on the
// main site (infiltr8-landing-page, src/content/legal.jsx): the legal notice
// also carries the Red-Book terms of use, and the privacy policy lists the
// one item the Red-Book stores in the browser (`theme`, the chosen theme).
// Absolute URLs, so they work the same in local previews.
const LINKS = [
  { href: 'https://infiltr8.io/en/legal-notice', label: 'Legal notice' },
  { href: 'https://infiltr8.io/en/privacy', label: 'Privacy' },
];

export function LegalLinks() {
  return (
    <nav aria-label="Legal" className="flex gap-4 px-2 text-xs text-fd-muted-foreground">
      {LINKS.map((link) => (
        <a key={link.href} href={link.href} className="transition-colors hover:text-fd-foreground">
          {link.label}
        </a>
      ))}
    </nav>
  );
}
