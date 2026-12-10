import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawn } from 'node:child_process'

const projectDirectory = resolve(fileURLToPath(new URL('..', import.meta.url)))
const mode = process.argv[2]
const isRelease = mode === 'release'
const isSync = mode === 'sync'
const localApi = 'http://10.0.2.2:8001'

if (!['sync', 'debug', 'release'].includes(mode)) {
  throw new Error('Choose android:sync, android:debug or android:release.')
}

const apiUrl = process.env.VITE_API_URL || (isRelease ? '' : localApi)
if (!apiUrl) {
  throw new Error('Set VITE_API_URL to the deployed HTTPS API before producing Android release builds.')
}
if (isRelease && !apiUrl.startsWith('https://')) {
  throw new Error('Android release builds require an HTTPS VITE_API_URL.')
}

const sdkDirectory = process.env.ANDROID_HOME ||
  process.env.ANDROID_SDK_ROOT ||
  join(homedir(), 'AppData', 'Local', 'Android', 'Sdk')
const gradleWrapper = join(projectDirectory, 'android', 'gradlew.bat')
if (!existsSync(join(sdkDirectory, 'platform-tools', 'adb.exe'))) {
  throw new Error(`Android SDK platform-tools were not found under ${sdkDirectory}.`)
}
if (!existsSync(gradleWrapper)) {
  throw new Error('Android project is missing. Run "npx cap add android" after installing dependencies.')
}

const environment = {
  ...process.env,
  ANDROID_HOME: sdkDirectory,
  ANDROID_SDK_ROOT: sdkDirectory,
  VITE_API_URL: apiUrl,
}

function run(command, args, cwd) {
  return new Promise((resolveRun, rejectRun) => {
    const child = spawn(command, args, {
      cwd,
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

const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm'
const npx = process.platform === 'win32' ? 'npx.cmd' : 'npx'
const gradleArgs = isRelease
  ? ['--no-daemon', 'assembleRelease', 'bundleRelease']
  : ['--no-daemon', 'assembleDebug']

await run(npm, ['run', 'build'], projectDirectory)
await run(npx, ['cap', 'sync', 'android'], projectDirectory)
if (!isSync) await run(gradleWrapper, gradleArgs, join(projectDirectory, 'android'))
