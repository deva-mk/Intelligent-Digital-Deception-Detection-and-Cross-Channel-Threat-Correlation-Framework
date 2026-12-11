const { app, BrowserWindow, dialog, Menu, net, protocol, session } = require('electron')
const { existsSync, statSync } = require('node:fs')
const { join, resolve, sep } = require('node:path')
const { pathToFileURL } = require('node:url')

protocol.registerSchemesAsPrivileged([{
  scheme: 'scamnex',
  privileges: {
    standard: true,
    secure: true,
    supportFetchAPI: true,
    corsEnabled: true,
  },
}])

const rendererDirectory = () => app.isPackaged
  ? join(process.resourcesPath, 'dist')
  : join(__dirname, '..', 'dist')

function installContentSecurityPolicy() {
  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    if (!details.url.startsWith('scamnex://app/')) {
      callback({})
      return
    }

    callback({
      responseHeaders: {
        ...details.responseHeaders,
        'Content-Security-Policy': [
          "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'; " +
          "worker-src 'self' blob: https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline'; " +
          "img-src 'self' data: blob:; font-src 'self' data:; " +
          "connect-src 'self' https: http://127.0.0.1:8000 http://localhost:8000 http://127.0.0.1:8001 http://localhost:8001 http://10.0.2.2:8001; " +
          "object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ],
      },
    })
  })
}

function installAppProtocol() {
  protocol.handle('scamnex', async request => {
    const requestUrl = new URL(request.url)
    if (requestUrl.hostname !== 'app') {
      return new Response('Unknown SCAMNEX resource.', { status: 404 })
    }

    const root = resolve(rendererDirectory())
    const requestedPath = decodeURIComponent(requestUrl.pathname)
    const candidate = resolve(root, `.${requestedPath}`)
    if (!candidate.startsWith(`${root}${sep}`) && candidate !== join(root, 'index.html')) {
      return new Response('Invalid resource path.', { status: 403 })
    }

    const filePath = existsSync(candidate) && statSync(candidate).isFile()
      ? candidate
      : join(root, 'index.html')
    if (!existsSync(filePath)) {
      return new Response('SCAMNEX web assets are missing. Rebuild the desktop app.', { status: 500 })
    }
    return net.fetch(pathToFileURL(filePath).toString())
  })
}

function installDownloadHandler() {
  session.defaultSession.on('will-download', (event, item) => {
    item.pause()
    dialog.showSaveDialog({
      title: 'Save SCAMNEX report',
      defaultPath: item.getFilename(),
      filters: [{ name: 'PDF documents', extensions: ['pdf'] }],
    }).then(({ canceled, filePath }) => {
      if (canceled || !filePath) {
        item.cancel()
        return
      }
      item.setSavePath(filePath)
      item.resume()
    }).catch(error => {
      console.error('Unable to choose a download location:', error)
      item.cancel()
    })
  })
}

function createWindow() {
  const window = new BrowserWindow({
    title: 'SCAMNEX | Threat Intelligence',
    width: 1440,
    height: 960,
    minWidth: 900,
    minHeight: 640,
    backgroundColor: '#07111f',
    icon: join(__dirname, '..', 'assets', 'scamnex.ico'),
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      webviewTag: false,
    },
  })

  window.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))
  window.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('scamnex://app/')) event.preventDefault()
  })
  window.loadURL('scamnex://app/').catch(error => {
    console.error('Unable to load the SCAMNEX desktop interface:', error)
    dialog.showErrorBox('SCAMNEX could not start', error.message)
  })
}

Menu.setApplicationMenu(Menu.buildFromTemplate([
  { label: 'File', submenu: [{ role: 'quit' }] },
  { label: 'Edit', submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' }, { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] },
]))

app.whenReady().then(() => {
  installContentSecurityPolicy()
  installAppProtocol()
  installDownloadHandler()
  session.defaultSession.setPermissionRequestHandler((_contents, _permission, callback) => callback(false))
  createWindow()
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow()
  })
}).catch(error => {
  console.error('SCAMNEX desktop initialization failed:', error)
  dialog.showErrorBox('SCAMNEX could not start', error.message)
  app.quit()
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
