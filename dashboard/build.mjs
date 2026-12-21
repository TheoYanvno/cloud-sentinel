// Builds the dashboard into dashboard/dist (one page, one script). Works the same on Windows, macOS and Linux.
import * as esbuild from 'esbuild';
await esbuild.build({ entryPoints: ['dashboard/src/main.jsx'], bundle: true, minify: true, outfile: 'dashboard/dist/app.js', jsx: 'automatic',
  define: { 'process.env.NODE_ENV': '"production"' }, logLevel: 'info' });
