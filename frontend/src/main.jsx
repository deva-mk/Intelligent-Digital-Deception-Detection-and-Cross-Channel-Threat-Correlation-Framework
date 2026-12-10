import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter, HashRouter } from 'react-router-dom'
import { Capacitor } from '@capacitor/core'
import App from './App'
import './styles.css'
import './motion.css'

const Router = Capacitor.isNativePlatform() || window.location.protocol === 'scamnex:'
  ? HashRouter
  : BrowserRouter

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <Router><App /></Router>
  </React.StrictMode>
)
