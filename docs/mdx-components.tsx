import defaultMdxComponents from 'fumadocs-ui/mdx'
import type { MDXComponents } from 'mdx/types'

/** 正文排版与代码高亮交给 Fumadocs，自定义组件由 MDX 文件自行 import */
export function getMDXComponents (components?: MDXComponents): MDXComponents {
  return {
    ...defaultMdxComponents,
    ...components,
  }
}
