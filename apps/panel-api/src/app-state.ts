import { lstatSync, mkdirSync, realpathSync } from 'node:fs'
import { isAbsolute, join } from 'node:path'
import { SetupStore } from './setup-store.ts'

export function openAppState(root: string, instanceId: string): SetupStore {
  const uid = process.geteuid?.()
  if (!uid || !isAbsolute(root) || root === '/' || realpathSync(root) !== root) {
    throw new Error('Invalid Panel data root')
  }
  const rootInfo = lstatSync(root)
  if (!rootInfo.isDirectory() || rootInfo.uid !== uid || (rootInfo.mode & 0o022) !== 0) {
    throw new Error('Unsafe Panel data root permissions')
  }

  const data = join(root, 'data')
  const app = join(data, 'app')
  for (const directory of [data, app]) {
    try {
      mkdirSync(directory, { mode: 0o700 })
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    }
    const info = lstatSync(directory)
    if (!info.isDirectory() || info.uid !== uid || (info.mode & 0o077) !== 0) {
      throw new Error('Unsafe Panel app-state directory')
    }
  }

  const database = join(app, 'app.sqlite')
  for (const suffix of ['', '-journal', '-wal', '-shm']) {
    const info = lstatSync(database + suffix, { throwIfNoEntry: false })
    if (info && (!info.isFile() || info.uid !== uid || info.nlink !== 1 || (info.mode & 0o077) !== 0)) {
      throw new Error('Unsafe Panel database file')
    }
  }
  return new SetupStore(database, Date.now, instanceId)
}
