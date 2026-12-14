import { createHash } from 'node:crypto'
import { defineConfig } from 'vite'
import { tokenCSS } from '../../packages/ui/src/token-css.ts'

export default defineConfig({
  publicDir: false,
  esbuild: { jsx: 'automatic' },
  build: {
    assetsInlineLimit: 0,
    sourcemap: false,
    modulePreload: { polyfill: false },
    target: 'es2022',
  },
  plugins: [{
    name: 'nodeveyr-design-tokens',
    resolveId: id => id === 'virtual:nodeveyr-tokens.css' ? id : undefined,
    load: id => id === 'virtual:nodeveyr-tokens.css' ? tokenCSS() : undefined,
  }, {
    name: 'nodeveyr-asset-manifest',
    enforce: 'post',
    generateBundle: {
      order: 'post',
      handler(_, bundle) {
        const manifest = Object.fromEntries(Object.keys(bundle).sort().map(name => {
          const output = bundle[name]!
          const bytes = output.type === 'asset' ? output.source : output.code
          return [name, createHash('sha256').update(bytes).digest('hex')]
        }))
        this.emitFile({ type: 'asset', fileName: 'asset-manifest.json', source: JSON.stringify(manifest, null, 2) + '\n' })
      },
    },
  }],
})
