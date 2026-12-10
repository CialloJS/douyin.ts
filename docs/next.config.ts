import { createMDX } from 'fumadocs-mdx/next'
import type { NextConfig } from 'next'

// GitHub Pages 项目站点部署在 /douyin.ts/ 下；本地开发留空
const base = process.env.DOCS_BASE ?? ''

const config: NextConfig = {
  output: 'export',
  basePath: base,
  assetPrefix: base || undefined,
  trailingSlash: true,
  images: { unoptimized: true },
  typedRoutes: false,
}

export default createMDX()(config)
