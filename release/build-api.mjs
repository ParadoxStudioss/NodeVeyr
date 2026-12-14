import { build } from 'esbuild'

await build({
  entryPoints: ['apps/panel-api/src/index.ts'],
  outfile: 'apps/panel-api/dist/panel.cjs',
  bundle: true,
  format: 'cjs',
  platform: 'node',
  target: 'node24',
  sourcemap: false,
  legalComments: 'eof',
})
