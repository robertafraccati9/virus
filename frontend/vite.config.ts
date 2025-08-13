import { defineConfig } from 'vite';

export default defineConfig({
  server: {
    proxy: {
      '/register': 'http://localhost:3000',
      '/login': 'http://localhost:3000',
      '/webauthn': 'http://localhost:3000',
      '/api': 'http://localhost:3000',
    },
  },
});
