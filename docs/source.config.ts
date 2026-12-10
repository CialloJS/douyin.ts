import { defineConfig, defineDocs } from 'fumadocs-mdx/config'

/** content 目录即文档集合：标题与顺序由 frontmatter / meta.json 控制 */
export const docs = defineDocs({ dir: 'content' })

export default defineConfig()
