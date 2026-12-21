// Integrity only: a matching digest does not establish signer trust.
import { createHash } from 'node:crypto'
import { constants } from 'node:fs'
import { lstat, readdir, readFile, mkdtemp, rm, open } from 'node:fs/promises'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { execFileSync } from 'node:child_process'
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
export async function fileDigest(path) {
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  try {
    const before = await handle.stat()
    if (!before.isFile() || before.nlink !== 1) throw Error('Not an independent regular file: '+path)
    const hash = createHash('sha256'); let size=0
    for await (const chunk of handle.createReadStream({autoClose:false})) { hash.update(chunk); size+=chunk.length }
    const after = await handle.stat(); const named = await lstat(path)
    const same = s => s.isFile() && s.nlink===1 && s.dev===before.dev && s.ino===before.ino && s.size===before.size && s.mtimeMs===before.mtimeMs && s.ctimeMs===before.ctimeMs
    if (size!==before.size || !same(after) || !same(named)) throw Error('File changed during verification: '+path)
    return hash.digest('hex')
  } finally { await handle.close() }
}
export async function inventory(root, exclude = () => false, prefix = '') {
  if (!(await lstat(root)).isDirectory()) throw Error('Not a directory: '+root)
  const result=[]
  for (const entry of await readdir(root,{withFileTypes:true})) {
    const name=prefix+entry.name
    if (exclude(name)) continue
    if (/[\r\n\\]/.test(name)) throw Error('Unsafe inventory path: '+name)
    if (entry.isDirectory()) result.push(...await inventory(join(root,entry.name),exclude,name+'/'))
    else if (entry.isFile()) result.push(name)
    else throw Error('Special file in inventory: '+name)
  }
  return result.sort()
}
export async function checksums(root, names) {
  const lines=[]
  for(let i=0;i<names.length;i+=16) lines.push(...await Promise.all(names.slice(i,i+16).map(async name => `${await fileDigest(join(root,name))}  ${name}`)))
  return lines.join('\n')+'\n'
}
export function canonicalTar(tree, output, epoch=0) {
  execFileSync('tar',['--format=ustar','--sort=name','--mtime=@'+epoch,'--owner=0','--group=0','--numeric-owner','--mode=u+rwX,go+rX,go-w','-cf',output,'-C',tree,'.'],{stdio:'inherit'})
}
export async function verifyPayload(destination, expected, epoch=0) {
  const tree=join(destination,'tree')
  const actual=await inventory(tree)
  if (JSON.stringify(actual)!==JSON.stringify([...expected].sort())) throw Error('Release file set differs from its manifest')
  const checksumFile=join(destination,'SHA256SUMS')
  await fileDigest(checksumFile)
  if (await readFile(checksumFile,'utf8')!==await checksums(tree,actual)) throw Error('Payload checksum mismatch')
  const temp=await mkdtemp(join(tmpdir(),'nv-tar-verify-'))
  try {
    const rebuilt=join(temp,'payload.tar'); canonicalTar(tree,rebuilt,epoch)
    if (await fileDigest(rebuilt)!==await fileDigest(join(destination,'nodeveyr-linux-amd64.tar'))) throw Error('Payload archive differs from canonical tree')
  } finally { await rm(temp,{recursive:true,force:true}) }
}
