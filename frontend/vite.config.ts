import { defineConfig, createLogger } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

const customLogger = createLogger();
const originalError = customLogger.error.bind(customLogger);
const originalWarn = customLogger.warn.bind(customLogger);

let lastProxyWarnTime = 0;
const PROXY_BANNER = '\x1b[33m[OpenWare Dev Proxy] Backend gateway offline at 127.0.0.1:8000. Start backend via ./scripts/dev.sh\x1b[0m';

const handleProxyMessage = (msg: string, originalFn: Function, options?: any) => {
  if (
    msg.includes('ECONNREFUSED') ||
    msg.includes('http proxy error') ||
    msg.includes('ws proxy error') ||
    msg.includes('proxy error')
  ) {
    const now = Date.now();
    if (now - lastProxyWarnTime >= 10000) {
      lastProxyWarnTime = now;
      console.warn(PROXY_BANNER);
    }
    return;
  }
  originalFn(msg, options);
};

customLogger.error = (msg, options) => handleProxyMessage(msg, originalError, options);
customLogger.warn = (msg, options) => handleProxyMessage(msg, originalWarn, options);

const createProxyErrorHandler = () => (proxy: any) => {
  proxy.on('error', (err: any, _req: any, resOrSocket: any) => {
    if (resOrSocket && 'writeHead' in resOrSocket && !resOrSocket.headersSent) {
      resOrSocket.writeHead(503, { 'Content-Type': 'application/json' });
      resOrSocket.end(
        JSON.stringify({
          detail: 'OpenWare API Gateway offline (127.0.0.1:8000). Start backend via ./scripts/dev.sh',
        })
      );
    } else if (resOrSocket && typeof resOrSocket.destroy === 'function') {
      resOrSocket.destroy();
    }
  });
};

// https://vite.dev/config/
export default defineConfig({
  customLogger,
  plugins: [
    react(),
    tailwindcss(),
  ],
  optimizeDeps: {
    esbuildOptions: {
      target: 'esnext',
    },
  },
  build: {
    target: 'esnext',
    chunkSizeWarningLimit: 600,
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor-react': ['react', 'react-dom', 'react-router-dom'],
          'vendor-novnc': ['@novnc/novnc'],
          'vendor-icons': ['lucide-react'],
        },
      },
    },
  },
  server: {
    port: 5173,
    host: '127.0.0.1',
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        configure: createProxyErrorHandler(),
      },
      '/health': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        configure: createProxyErrorHandler(),
      },
      '/ws': {
        target: 'ws://127.0.0.1:8000',
        ws: true,
        changeOrigin: true,
        configure: createProxyErrorHandler(),
      },
    },
  },
})
