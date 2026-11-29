import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/600.css';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/700.css';

import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import { installGlobalAuthFetchInterceptor } from './utils/authClient';
import './theme/tokens.css';
import './theme/pure_black.css';

// Install global API authentication header interceptor before mount
installGlobalAuthFetchInterceptor();

// Immediate pre-mount theme synchronization
try {
  const initialTheme =
    localStorage.getItem('malvim_theme') ||
    localStorage.getItem('malvim-theme') ||
    'blueprint';
  document.documentElement.setAttribute('data-theme', initialTheme);
} catch {
  // ignore storage errors
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
