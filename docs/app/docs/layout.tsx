import type { ReactNode } from 'react'
import { DocsLayout } from 'fumadocs-ui/layouts/docs'
import { RootProvider } from 'fumadocs-ui/provider/next'
import { Logo } from '@/components/logo'
import { source } from '@/lib/source'

/** 文档区统一使用 Fumadocs 布局：侧边栏、TOC、移动抽屉与主题都由官方组件提供 */
export default function Layout ({ children }: { children: ReactNode }) {
  return (
    <RootProvider theme={{ enabled: true }} search={{ enabled: false }}>
      <DocsLayout
        tree={source.getPageTree()}
        nav={{
          title: (
            <span className="flex items-center gap-2 font-semibold">
              <Logo size={20} />
              douyin.ts
            </span>
          ),
        }}
        githubUrl="https://github.com/CialloJS/douyin.ts"
        links={[
          { type: 'main', text: '指南', url: '/docs/guide' },
          { type: 'main', text: '事件', url: '/docs/events/message' },
          { type: 'main', text: 'API', url: '/docs/api/msg' },
        ]}
      >
        {children}
      </DocsLayout>
    </RootProvider>
  )
}
