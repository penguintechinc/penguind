// Runs a program with an argument array, never through a shell.
import { execFile } from 'node:child_process'
import { basename } from 'node:path'

export const DEFAULT_TIMEOUT_MS = 15_000

export function run(file, args, { timeout = DEFAULT_TIMEOUT_MS } = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      args,
      { timeout, maxBuffer: 4 * 1024 * 1024, shell: false, windowsHide: true },
      (error, stdout) => {
        if (!error) return resolve(String(stdout))
        // stderr and the full command line can name socket paths, so neither is kept.
        const failure = new Error(
          `${basename(file)} failed (${error.killed ? 'timed out' : `exit ${error.code ?? error.signal}`})`
        )
        failure.exitCode = error.code
        reject(failure)
      }
    )
  })
}
