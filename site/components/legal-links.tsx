// Legal links in the sidebar footer, on every page. Both pages live on the
// main site (infiltr8-landing-page, src/content/legal.jsx): the legal notice
// also carries the Red-Book terms of use, and the privacy policy lists the
// one item the Red-Book stores in the browser (`theme`, the chosen theme).
// Absolute URLs, so they work the same in local previews.
import { Fragment } from 'react';

const LINKS = [
  { href: 'https://infiltr8.io/en/legal-notice', label: 'Legal notice' },
  { href: 'https://infiltr8.io/en/privacy', label: 'Privacy' },
];

export function LegalLinks() {
  return (
    // Centred fine print, set off from the icon bar above it. Flush under the
    // bar and left-aligned, the two links landed directly beneath the RSS and
    // GitHub icons and read as their captions.
    // first:mt-2 is the mobile drawer, where this nav is the footer's only
    // child: with the container's pt-2 it matches the 1rem below it.
    <nav
      aria-label="Legal"
      className="mt-2.5 flex items-center justify-center gap-2 text-xs text-fd-muted-foreground first:mt-2"
    >
      {LINKS.map((link, i) => (
        <Fragment key={link.href}>
          {i > 0 ? <span aria-hidden="true">·</span> : null}
          <a href={link.href} className="transition-colors hover:text-fd-foreground">
            {link.label}
          </a>
        </Fragment>
      ))}
    </nav>
  );
}
