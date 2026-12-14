import { mkdir, readFile, writeFile } from 'node:fs/promises'
import { EnvelopeSchema, EventSchema, OperationSchema, PanelReadySchema, ReadinessSchema } from './src/index.ts'

const path = new URL('./generated/stage-01.schema.json', import.meta.url)
const contents = JSON.stringify({
  $schema: 'http://json-schema.org/draft-07/schema#',
  definitions: { PanelReady: PanelReadySchema, Readiness: ReadinessSchema, Envelope: EnvelopeSchema, Operation: OperationSchema, Event: EventSchema },
}, null, 2) + '\n'
if (process.argv.includes('--check')) {
  const saved = await readFile(path, 'utf8')
  if (saved.replaceAll('\r\n', '\n') !== contents) throw new Error('Generated contracts are stale')
} else {
  await mkdir(new URL('./generated/', import.meta.url), { recursive: true })
  await writeFile(path, contents)
}
