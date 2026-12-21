import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';
import { Rss } from 'lucide-react';
import { LinkedInIcon, XIcon } from '@/components/social-icons';
import { gitConfig } from './shared';
import { withBase } from './seo';

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: (
        <>
          {/* the shield's inner "8" is white in one variant and near-black in
              the other, so the mark must follow the theme */}
          <img src={withBase("/assets/mark-light.png")} alt="" width={20} height={20}
               className="shrink-0 dark:hidden" />
          <img src={withBase("/assets/mark-dark.png")} alt="" width={20} height={20}
               className="hidden shrink-0 dark:block" />
          <span className="font-medium">
            Infiltr8: <span className="text-fd-primary">Red-Book</span>
          </span>
        </>
      ),
    },
    githubUrl: `https://github.com/${gitConfig.user}/${gitConfig.repo}`,
    links: [
      {
        type: 'icon',
        label: 'RSS feed',
        text: 'RSS',
        icon: <Rss className="size-4" />,
        url: withBase('/rss.xml'),
        external: true,
      },
      {
        type: 'icon',
        label: 'X (Twitter)',
        text: 'X',
        icon: <XIcon />,
        url: 'https://x.com/infiltr8_io',
        external: true,
      },
      {
        type: 'icon',
        label: 'LinkedIn',
        text: 'LinkedIn',
        icon: <LinkedInIcon />,
        url: 'https://www.linkedin.com/company/infiltr8',
        external: true,
      },
    ],
  };
}
