import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath, pathToFileURL } from 'node:url';

const API_PORT = 4173;
const API = `http://127.0.0.1:${API_PORT}`;

/**
 * `npm run dev` serves the UI on :5173 and proxies /api to the Warden API on
 * :4173. When nothing answers there, this plugin starts the API in the same
 * process (project: WARDEN_PROJECT, else the repository root), so the
 * dashboard works without a second terminal. An API you started yourself
 * (`warden serve`) is used as is.
 */
function wardenApi() {
  let api = null;
  return {
    name: 'warden-api',
    apply: 'serve',
    async configureServer(server) {
      const log = (msg) => server.config.logger.info(`  [warden] ${msg}`, { timestamp: true });
      try {
        const res = await fetch(`${API}/api/health`, { signal: AbortSignal.timeout(800) });
        const body = await res.json().catch(() => null);
        if (body?.ok) {
          log(`using the Warden API already running on :${API_PORT} (project ${body.project})`);
          return;
        }
        log(`port ${API_PORT} is taken by something that isn't the Warden API; stop it or run "warden serve" on that port`);
        return;
      } catch {
        // nothing listening: start it below
      }
      // Imported at run time (not bundled with this config) so the backend's own file paths resolve.
      const serverModule = pathToFileURL(fileURLToPath(new URL('../backend/src/server.js', import.meta.url))).href;
      const { createWardenServer } = await import(serverModule);
      const projectDir = process.env.WARDEN_PROJECT ?? fileURLToPath(new URL('..', import.meta.url));
      api = createWardenServer({ projectDir });
      await new Promise((resolve, reject) => {
        api.once('error', reject);
        api.listen(API_PORT, '127.0.0.1', resolve);
      }).then(
        () => log(`started the Warden API on :${API_PORT} for ${projectDir}`),
        (err) => log(`could not start the Warden API on :${API_PORT}: ${err.message}`),
      );
      server.httpServer?.once('close', () => api?.close());
    },
  };
}

// The proxy drops the browser's Origin header: the Warden API rejects cross-origin
// requests, and the dev server is a different origin from the API.
export default defineConfig({
  plugins: [react(), wardenApi()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: API,
        changeOrigin: true,
        configure: (proxy) => {
          proxy.on('proxyReq', (req) => req.removeHeader('origin'));
        },
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
    // Two pages: the landing page at / (index.html) and the dashboard at /app/ (app/index.html).
    rollupOptions: {
      input: {
        landing: fileURLToPath(new URL('./index.html', import.meta.url)),
        dashboard: fileURLToPath(new URL('./app/index.html', import.meta.url)),
      },
    },
  },
});
