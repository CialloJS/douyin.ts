import { docs } from '@/.source/server'
import { loader } from 'fumadocs-core/source'

/** 页面树由 content 下的 MDX 与 meta.json 生成，slug 即 /docs/<slug> */
export const source = loader({
  baseUrl: '/docs',
  source: docs.toFumadocsSource(),
})
