import axios from 'axios'
import { Capacitor } from '@capacitor/core'

const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000' })

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('scamnex_token')
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

export async function downloadReport(analysisId) {
  const { data } = await api.get(`/api/reports/${analysisId}.pdf`, {
    responseType: 'blob',
  })
  const filename = `scamnex-investigation-${analysisId}.pdf`

  if (Capacitor.isNativePlatform()) {
    const [{ Directory, Filesystem }, { Share }] = await Promise.all([
      import('@capacitor/filesystem'),
      import('@capacitor/share'),
    ])
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader()
      reader.onerror = () => reject(new Error('The PDF could not be prepared for sharing.'))
      reader.onload = () => resolve(reader.result)
      reader.readAsDataURL(data)
    })
    const saved = await Filesystem.writeFile({
      path: filename,
      data: dataUrl.split(',')[1],
      directory: Directory.Cache,
    })
    await Share.share({
      title: 'SCAMNEX investigation report',
      text: filename,
      url: saved.uri,
      dialogTitle: 'Save or share report',
    })
    return
  }

  const url = URL.createObjectURL(data)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export default api
