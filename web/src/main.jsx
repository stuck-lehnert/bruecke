import React from 'react'
import { createRoot } from 'react-dom/client'
import { App } from './App.jsx'
import { LocaleProvider } from './i18n.jsx'
import './styles.css'

const colorScheme = window.matchMedia('(prefers-color-scheme: dark)')
const applyColorScheme = () => {
  document.documentElement.dataset.theme = colorScheme.matches ? 'dark' : 'light'
}

applyColorScheme()
colorScheme.addEventListener('change', applyColorScheme)

createRoot(document.getElementById('root')).render(
  <LocaleProvider>
    <App />
  </LocaleProvider>,
)
