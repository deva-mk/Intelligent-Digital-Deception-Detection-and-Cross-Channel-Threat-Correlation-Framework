import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'

const projectDirectory = resolve(fileURLToPath(new URL('..', import.meta.url)))
const [action, target] = process.argv.slice(2)
const localBuild = target === 'local'

if (!['start', 'package', 'make'].includes(action)) {
  throw new Error('Choose desktop:start, desktop:package or desktop:make.')
}
if (action === 'make' && process.platform !== 'win32') {
  throw new Error('Windows installers can only be produced on Windows.')
}

const apiUrl = localBuild
  ? process.env.VITE_API_URL || 'http://127.0.0.1:8001'
  : process.env.VITE_API_URL
if (!apiUrl) {
  throw new Error('Set VITE_API_URL to the deployed HTTPS API before packaging the desktop app.')
}
if (!localBuild && !apiUrl.startsWith('https://')) {
  throw new Error('Production desktop builds require an HTTPS VITE_API_URL.')
}

const environment = { ...process.env, VITE_API_URL: apiUrl }
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm'
const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx'

function run(command, args) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(command, args, {
      cwd: projectDirectory,
      env: environment,
      stdio: 'inherit',
      shell: process.platform === 'win32',
    })
    child.on('error', rejectRun)
    child.on('exit', code => {
      if (code === 0) resolveRun()
      else rejectRun(new Error(`${command} ${args.join(' ')} exited with code ${code}.`))
    })
  })
}

await run(npm, ['run', 'build'])
if (action === 'start') await run(npx, ['electron', '.'])
else await run(npx, ['electron-forge', action])
